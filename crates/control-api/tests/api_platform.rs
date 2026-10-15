use control_api::authentication::{PlatformPermission, Principal};
use control_api::platform::{
    AdoptReleaseBody, CreateLegalHold, CreatePrivacyIncident, CreatePrivacyRequest,
    CreateRetentionRun, DeleteWorkshopBody, LegalHoldCreationCommand, LegalHoldReleaseCommand,
    PlatformAuditQuery, PlatformError, PlatformOperationQuery, PlatformRoleGrant,
    PlatformRoleGrantCommand, PlatformRoleRevoke, PlatformRoleRevokeCommand,
    PlatformServiceOrigins, PrivacyDecision, PrivacyDecisionCommand, PrivacyIncidentAssessment,
    PrivacyIncidentAssessmentCommand, PrivacyIncidentCreationCommand, PrivacyProductionGateError,
    PrivacyRequestCreationCommand, ProcessorTaskAcknowledgement,
    ProcessorTaskAcknowledgementCommand, ReleaseAdoptionCommand, ReleaseLegalHold,
    ReleasePreflightCommand, ReleasePublicationCommand, RetentionRunCommand,
    WorkshopDeletionCommand, acknowledge_processor_task, adopt_release, assess_privacy_incident,
    audit_events, authorize, authorize_privacy_request_creation,
    authorize_production_personal_data, confirm_release_adoption, confirm_workshop_deletion,
    create_legal_hold, create_privacy_incident, create_privacy_request, create_retention_run,
    decide_privacy_request, email_deliveries, grant_platform_role, operations, overview,
    platform_privacy_requests, platform_roles, preflight_release, privacy_overview,
    publish_release, reconcile_workshop, release, release_legal_hold, release_tenants, releases,
    retry_failed_release, revoke_platform_role, schedule_workshop_deletion, status,
    subject_privacy_request, subject_privacy_requests, users, validate_legal_hold_creation,
    validate_legal_hold_release, validate_platform_role_grant, validate_platform_role_revoke,
    validate_privacy_decision, validate_privacy_incident_assessment,
    validate_privacy_incident_creation, validate_privacy_request_creation,
    validate_processor_task_acknowledgement, validate_retention_run, workshop_detail, workshops,
};
use control_persistence::Store;
use control_persistence::api_platform::{PlatformOverviewStore, PrivacyProductionGateStore};
use sha2::{Digest as _, Sha256};
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

struct Fixture {
    store: Store,
    tenant_store: control_persistence::TenantStore,
    admin: sqlx::PgPool,
    database_name: String,
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn production_privacy_gate_preserves_bypass_decision_and_missing_singleton_semantics() {
    let fixture = fixture().await;
    let gate = PrivacyProductionGateStore::new(fixture.store.clone());

    sqlx::query(
        "update control.privacy_platform_state set production_personal_data_allowed=false,version=version+1 where singleton",
    )
    .execute(fixture.store.pool())
    .await
    .expect("disable production personal-data processing");
    assert!(matches!(
        authorize_production_personal_data(&gate, false, "/v1/workshops").await,
        Err(PrivacyProductionGateError::Blocked(
            "personal-data processing is blocked until controller, retention, processing-register and DPIA approvals are recorded"
        ))
    ));

    let approver_id = Uuid::new_v4();
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(approver_id)
        .bind(format!("privacy-gate-{approver_id}@example.test"))
        .execute(fixture.store.pool())
        .await
        .expect("insert privacy gate approver");
    sqlx::query("insert into control.retention_policy_versions(version,status,policy,policy_digest,controller_ref,approval_ref,approved_by,approved_at) values(1,'approved','{}',concat('sha256:',repeat('a',64)),'controller:test','retention-approval:test',$1,now())")
        .bind(approver_id)
        .execute(fixture.store.pool())
        .await
        .expect("insert approved retention policy");
    sqlx::query("insert into control.processing_register_versions(version,status,activities,register_digest,controller_ref,approval_ref,approved_by,approved_at) values(1,'approved','[]',concat('sha256:',repeat('b',64)),'controller:test','register-approval:test',$1,now())")
        .bind(approver_id)
        .execute(fixture.store.pool())
        .await
        .expect("insert approved processing register");
    sqlx::query(
        "update control.privacy_platform_state set controller_ref='controller:test',approved_retention_policy_version=1,approved_processing_register_version=1,dpia_approval_ref='dpia:test',production_personal_data_allowed=true,version=version+1 where singleton",
    )
    .execute(fixture.store.pool())
    .await
    .expect("approve production personal-data processing");
    authorize_production_personal_data(&gate, false, "/v1/workshops")
        .await
        .expect("durably approved request");

    sqlx::query("delete from control.privacy_platform_state where singleton")
        .execute(fixture.store.pool())
        .await
        .expect("remove singleton to prove bypass does not query");
    authorize_production_personal_data(&gate, false, "/health/ready")
        .await
        .expect("path bypass without singleton read");
    authorize_production_personal_data(&gate, true, "/v1/workshops")
        .await
        .expect("synthetic-data bypass without singleton read");
    assert!(matches!(
        authorize_production_personal_data(&gate, false, "/v1/workshops").await,
        Err(PrivacyProductionGateError::Persistence(
            control_persistence::PersistenceError::NotFound
        ))
    ));

    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn privacy_decision_is_atomic_replayable_and_revalidates_authority() {
    let fixture = fixture().await;
    let overview = PlatformOverviewStore::new(fixture.store.clone());
    let mutations = control_persistence::api_platform::PlatformMutationStore::new(
        fixture.store.clone(),
        fixture.tenant_store.clone(),
    );
    let reviewer_id = Uuid::new_v4();
    let subject_id = Uuid::new_v4();
    let reviewer = Principal {
        user_id: reviewer_id,
        issuer: "https://identity.example.test".into(),
        subject: "privacy-reviewer".into(),
        email: "privacy-reviewer@example.test".into(),
        recent_strong_authentication: true,
    };
    for (id, email) in [
        (reviewer_id, reviewer.email.as_str()),
        (subject_id, "privacy-subject@example.test"),
    ] {
        sqlx::query("insert into control.users(id,email) values($1,$2)")
            .bind(id)
            .bind(email)
            .execute(fixture.store.pool())
            .await
            .expect("insert privacy decision user");
    }
    sqlx::query("insert into control.platform_role_assignments(id,user_id,role,granted_by,grant_reason_code) values($1,$2,'technical_admin',$2,'test')")
        .bind(Uuid::new_v4()).bind(reviewer_id).execute(fixture.store.pool()).await
        .expect("insert required technical administrator");
    let role_id = Uuid::new_v4();
    sqlx::query("insert into control.platform_role_assignments(id,user_id,role,granted_by,grant_reason_code) values($1,$2,'privacy_reviewer',$2,'test')")
        .bind(role_id).bind(reviewer_id).execute(fixture.store.pool()).await
        .expect("insert privacy reviewer authority");

    assert!(matches!(
        validate_privacy_decision(
            &overview,
            &reviewer,
            Uuid::new_v4(),
            PrivacyDecision {
                decision: "invalid".into(),
                decision_code: None
            },
        )
        .await,
        Err(PlatformError::Validation(
            "decision must be review, approve or refuse"
        ))
    ));
    let weak = Principal {
        recent_strong_authentication: false,
        ..reviewer.clone()
    };
    assert!(matches!(
        validate_privacy_decision(
            &overview,
            &weak,
            Uuid::new_v4(),
            PrivacyDecision {
                decision: "approve".into(),
                decision_code: Some("verified".into())
            },
        )
        .await,
        Err(PlatformError::Precondition(
            "recent multi-factor or phishing-resistant authentication is required"
        ))
    ));
    assert!(matches!(
        validate_privacy_decision(
            &overview,
            &reviewer,
            Uuid::new_v4(),
            PrivacyDecision {
                decision: "approve".into(),
                decision_code: Some("verified".into())
            },
        )
        .await,
        Err(PlatformError::Conflict(
            "a data controller must be formally recorded before a request can be approved or refused"
        ))
    ));

    sqlx::query("insert into control.processing_register_versions(version,status,activities,register_digest,controller_ref) values(8,'draft','[]',concat('sha256:',repeat('8',64)),'controller:test')")
        .execute(fixture.store.pool()).await.expect("insert privacy processing register");
    sqlx::query("insert into control.processor_approvals(id,processing_register_version,provider_key,purpose_key,region,eea,article_28_terms_ref,status,valid_from) values($1,8,'mail_vendor','transactional_mail','eu-west',true,'terms:test','approved',now() - interval '1 day')")
        .bind(Uuid::new_v4()).execute(fixture.store.pool()).await.expect("insert approved processor");
    sqlx::query("update control.privacy_platform_state set controller_ref='controller:test',approved_processing_register_version=8,version=version+1 where singleton")
        .execute(fixture.store.pool()).await.expect("record privacy controller");
    let request_id = Uuid::new_v4();
    sqlx::query("insert into control.data_subject_requests(id,subject_user_id,request_type,status,requested_at,due_at,version) values($1,$2,'access','received',now(),now()+interval '30 days',4)")
        .bind(request_id).bind(subject_id).execute(fixture.store.pool()).await.expect("insert privacy request");

    let authority = authorize(&overview, &reviewer, PlatformPermission::ReviewPrivacy)
        .await
        .expect("mint privacy authority");
    let view = authorize(&overview, &reviewer, PlatformPermission::ViewPlatform)
        .await
        .expect("mint substituted authority");
    let review = validate_privacy_decision(
        &overview,
        &reviewer,
        request_id,
        PrivacyDecision {
            decision: "review".into(),
            decision_code: None,
        },
    )
    .await
    .expect("validate review");
    assert!(matches!(
        decide_privacy_request(
            &mutations,
            &view,
            review,
            PrivacyDecisionCommand {
                idempotency_key: "privacy-review-substituted".into(),
                expected_version: 4,
                correlation_id: Uuid::new_v4(),
                trace_context: control_persistence::W3cTraceContext::default(),
            },
        )
        .await,
        Err(PlatformError::Forbidden)
    ));
    let review = validate_privacy_decision(
        &overview,
        &reviewer,
        request_id,
        PrivacyDecision {
            decision: "review".into(),
            decision_code: None,
        },
    )
    .await
    .expect("validate review");
    let reviewed = decide_privacy_request(
        &mutations,
        &authority,
        review,
        PrivacyDecisionCommand {
            idempotency_key: "privacy-review".into(),
            expected_version: 4,
            correlation_id: Uuid::new_v4(),
            trace_context: control_persistence::W3cTraceContext::default(),
        },
    )
    .await
    .expect("review privacy request");
    assert_eq!((reviewed.status, reviewed.version), (200, 5));
    assert_eq!(reviewed.body["status"], "controller_review");

    let approved = validate_privacy_decision(
        &overview,
        &reviewer,
        request_id,
        PrivacyDecision {
            decision: "approve".into(),
            decision_code: Some("verified".into()),
        },
    )
    .await
    .expect("validate approval");
    let approval_key = format!("privacy-approve-{request_id}");
    let outcome = decide_privacy_request(
        &mutations,
        &authority,
        approved,
        PrivacyDecisionCommand {
            idempotency_key: approval_key.clone(),
            expected_version: 5,
            correlation_id: Uuid::new_v4(),
            trace_context: control_persistence::W3cTraceContext::default(),
        },
    )
    .await
    .expect("approve privacy request");
    assert_eq!((outcome.status, outcome.version), (202, 7));
    let operation_id = outcome.body["operation_id"].as_str().expect("operation id");
    let stored = sqlx::query_as::<_, (String, Option<String>, i64, Option<Uuid>)>(
        "select status,decision_code,version,operation_id from control.data_subject_requests where id=$1",
    ).bind(request_id).fetch_one(fixture.store.pool()).await.expect("read decided request");
    assert_eq!(
        stored,
        (
            "approved".into(),
            Some("verified".into()),
            7,
            Some(Uuid::parse_str(operation_id).expect("valid operation id"))
        )
    );
    let tasks = sqlx::query_as::<_, (String, String)>("select processor_key,action from control.data_subject_processor_tasks where data_subject_request_id=$1 order by processor_key")
        .bind(request_id).fetch_all(fixture.store.pool()).await.expect("read processor tasks");
    assert_eq!(
        tasks,
        vec![
            ("control".into(), "export".into()),
            ("mail_vendor".into(), "export".into())
        ]
    );
    let counts = sqlx::query_as::<_, (i64, i64, i64, i64)>("select (select count(*) from control.commands where scope=$1),(select count(*) from control.operations where kind='privacy.data_subject_request'),(select count(*) from control.audit_events where action='privacy.request.decision'),(select count(*) from control.data_subject_processor_tasks where data_subject_request_id=$2)")
        .bind(format!("platform:privacy-request:{request_id}")).bind(request_id)
        .fetch_one(fixture.store.pool()).await.expect("read privacy decision counts");
    assert_eq!(counts, (2, 1, 2, 2));

    let replay = validate_privacy_decision(
        &overview,
        &reviewer,
        request_id,
        PrivacyDecision {
            decision: "approve".into(),
            decision_code: Some("verified".into()),
        },
    )
    .await
    .expect("validate replay");
    let replayed = decide_privacy_request(
        &mutations,
        &authority,
        replay,
        PrivacyDecisionCommand {
            idempotency_key: approval_key.clone(),
            expected_version: 5,
            correlation_id: Uuid::new_v4(),
            trace_context: control_persistence::W3cTraceContext::default(),
        },
    )
    .await
    .expect("replay approval");
    assert_eq!(
        (replayed.status, replayed.version, replayed.body),
        (outcome.status, outcome.version, outcome.body)
    );
    let replay_counts = sqlx::query_as::<_, (i64, i64, i64, i64)>("select (select count(*) from control.commands where scope=$1),(select count(*) from control.operations where kind='privacy.data_subject_request'),(select count(*) from control.audit_events where action='privacy.request.decision'),(select count(*) from control.data_subject_processor_tasks where data_subject_request_id=$2)")
        .bind(format!("platform:privacy-request:{request_id}")).bind(request_id)
        .fetch_one(fixture.store.pool()).await.expect("read replay counts");
    assert_eq!(replay_counts, counts);
    let substitute = validate_privacy_decision(
        &overview,
        &reviewer,
        request_id,
        PrivacyDecision {
            decision: "approve".into(),
            decision_code: Some("different".into()),
        },
    )
    .await
    .expect("validate substitution");
    assert!(matches!(
        decide_privacy_request(
            &mutations,
            &authority,
            substitute,
            PrivacyDecisionCommand {
                idempotency_key: approval_key,
                expected_version: 5,
                correlation_id: Uuid::new_v4(),
                trace_context: control_persistence::W3cTraceContext::default()
            }
        )
        .await,
        Err(PlatformError::Conflict(
            "Idempotency-Key was already used for another request"
        ))
    ));
    assert_eq!(sqlx::query_as::<_, (i64, i64, i64, i64)>("select (select count(*) from control.commands where scope=$1),(select count(*) from control.operations where kind='privacy.data_subject_request'),(select count(*) from control.audit_events where action='privacy.request.decision'),(select count(*) from control.data_subject_processor_tasks where data_subject_request_id=$2)")
        .bind(format!("platform:privacy-request:{request_id}")).bind(request_id).fetch_one(fixture.store.pool()).await.expect("read substitution counts"), counts);

    let denied_id = Uuid::new_v4();
    sqlx::query("insert into control.data_subject_requests(id,subject_user_id,request_type,status,requested_at,due_at,version) values($1,$2,'erasure','received',now(),now()+interval '30 days',1)")
        .bind(denied_id).bind(subject_id).execute(fixture.store.pool()).await.expect("insert denied request");
    let denied = validate_privacy_decision(
        &overview,
        &reviewer,
        denied_id,
        PrivacyDecision {
            decision: "review".into(),
            decision_code: None,
        },
    )
    .await
    .expect("validate denied review");
    let command_count = sqlx::query_scalar::<_, i64>("select count(*) from control.commands")
        .fetch_one(fixture.store.pool())
        .await
        .expect("count commands before rollback cases");
    let stale = validate_privacy_decision(
        &overview,
        &reviewer,
        denied_id,
        PrivacyDecision {
            decision: "review".into(),
            decision_code: None,
        },
    )
    .await
    .expect("validate stale review");
    assert!(matches!(
        decide_privacy_request(
            &mutations,
            &authority,
            stale,
            PrivacyDecisionCommand {
                idempotency_key: "privacy-stale".into(),
                expected_version: 2,
                correlation_id: Uuid::new_v4(),
                trace_context: control_persistence::W3cTraceContext::default()
            }
        )
        .await,
        Err(PlatformError::PreconditionFailed("If-Match is stale"))
    ));
    let missing = validate_privacy_decision(
        &overview,
        &reviewer,
        Uuid::new_v4(),
        PrivacyDecision {
            decision: "review".into(),
            decision_code: None,
        },
    )
    .await
    .expect("validate missing review");
    assert!(matches!(
        decide_privacy_request(
            &mutations,
            &authority,
            missing,
            PrivacyDecisionCommand {
                idempotency_key: "privacy-missing".into(),
                expected_version: 1,
                correlation_id: Uuid::new_v4(),
                trace_context: control_persistence::W3cTraceContext::default()
            }
        )
        .await,
        Err(PlatformError::NotFound)
    ));
    assert_eq!(
        sqlx::query_scalar::<_, i64>("select count(*) from control.commands")
            .fetch_one(fixture.store.pool())
            .await
            .expect("count commands after rollback cases"),
        command_count
    );
    sqlx::query("update control.platform_role_assignments set revoked_at=now(),revoked_by=$2,revoke_reason_code='test',version=version+1 where id=$1")
        .bind(role_id).bind(reviewer_id).execute(fixture.store.pool()).await.expect("revoke reviewer after minting");
    assert!(matches!(
        decide_privacy_request(
            &mutations,
            &authority,
            denied,
            PrivacyDecisionCommand {
                idempotency_key: "privacy-denied".into(),
                expected_version: 1,
                correlation_id: Uuid::new_v4(),
                trace_context: control_persistence::W3cTraceContext::default()
            }
        )
        .await,
        Err(PlatformError::Forbidden)
    ));
    let denied_state = sqlx::query_as::<_, (String, i64)>(
        "select status,version from control.data_subject_requests where id=$1",
    )
    .bind(denied_id)
    .fetch_one(fixture.store.pool())
    .await
    .expect("read denied state");
    assert_eq!(denied_state, ("received".into(), 1));
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn privacy_request_creation_locks_scope_replays_and_rolls_back_atomically() {
    let fixture = fixture().await;
    let mutations = control_persistence::api_platform::PlatformMutationStore::new(
        fixture.store.clone(),
        fixture.tenant_store.clone(),
    );
    let subject = Principal {
        user_id: Uuid::new_v4(),
        issuer: "https://identity.example.test".into(),
        subject: "privacy-subject".into(),
        email: "privacy-subject-create@example.test".into(),
        recent_strong_authentication: false,
    };
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(subject.user_id)
        .bind(&subject.email)
        .execute(fixture.store.pool())
        .await
        .expect("insert privacy subject");
    let workshop = Uuid::new_v4();
    sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,'Privacy request tenant','Europe/Paris')")
        .bind(workshop).bind(format!("privacy-request-{}", workshop.simple())).execute(fixture.store.pool()).await.expect("insert privacy workshop");
    let owner = Uuid::new_v4();
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(owner)
        .bind(format!("privacy-owner-{owner}@example.test"))
        .execute(fixture.store.pool())
        .await
        .expect("insert privacy workshop owner");
    sqlx::query("insert into control.memberships(workshop_id,user_id,role) values($1,$2,'owner')")
        .bind(workshop)
        .bind(owner)
        .execute(fixture.store.pool())
        .await
        .expect("insert privacy owner membership");
    sqlx::query("insert into control.memberships(workshop_id,user_id,role) values($1,$2,'viewer')")
        .bind(workshop)
        .bind(subject.user_id)
        .execute(fixture.store.pool())
        .await
        .expect("insert privacy membership");
    let unauthorized = validate_privacy_request_creation(CreatePrivacyRequest {
        request_type: "access".into(),
        workshop_ids: Some(vec![Uuid::new_v4()]),
    })
    .expect("validate unauthorized scope");
    assert!(matches!(
        authorize_privacy_request_creation(&mutations, &subject, &unauthorized).await,
        Err(PlatformError::Forbidden)
    ));
    let validated = validate_privacy_request_creation(CreatePrivacyRequest {
        request_type: "restriction".into(),
        workshop_ids: Some(vec![workshop]),
    })
    .expect("validate scoped restriction");
    authorize_privacy_request_creation(&mutations, &subject, &validated)
        .await
        .expect("preflight current membership");
    let request_id = Uuid::new_v4();
    let correlation_id = Uuid::new_v4();
    let first = create_privacy_request(
        &mutations,
        &subject,
        validated,
        PrivacyRequestCreationCommand {
            idempotency_key: "privacy-request-scoped".into(),
            request_id,
            correlation_id,
        },
    )
    .await
    .expect("create scoped restriction");
    let control_api::platform::PrivacyRequestCreationReply::Completed { body } = first else {
        panic!("new request must complete")
    };
    assert_eq!((body.id, body.version), (request_id, 1));
    let durable: (i64, i64, i64, i64, Option<String>) = sqlx::query_as(
        "select (select count(*) from control.data_subject_requests where id=$1 and subject_user_id=$2 and request_type='restriction' and scope->'workshop_ids'=$3),
                (select count(*) from control.processing_holds where data_subject_request_id=$1 and subject_user_id=$2 and workshop_id=$4),
                (select count(*) from control.audit_events where target_id=$5 and action='privacy.request.create' and correlation_id=$6),
                (select count(*) from control.commands where idempotency_key='privacy-request-scoped' and state='completed' and response_status=201 and result_ref is null),
                (select response_body->>'id' from control.commands where idempotency_key='privacy-request-scoped')"
    ).bind(request_id).bind(subject.user_id).bind(serde_json::json!([workshop])).bind(workshop)
        .bind(request_id.to_string()).bind(correlation_id).fetch_one(fixture.store.pool()).await.expect("read privacy request effects");
    assert_eq!(durable, (1, 1, 1, 1, Some(request_id.to_string())));

    let replay_validated = validate_privacy_request_creation(CreatePrivacyRequest {
        request_type: "restriction".into(),
        workshop_ids: Some(vec![workshop]),
    })
    .expect("validate replay");
    authorize_privacy_request_creation(&mutations, &subject, &replay_validated)
        .await
        .expect("preflight replay membership");
    let replay = create_privacy_request(
        &mutations,
        &subject,
        replay_validated,
        PrivacyRequestCreationCommand {
            idempotency_key: "privacy-request-scoped".into(),
            request_id: Uuid::new_v4(),
            correlation_id: Uuid::new_v4(),
        },
    )
    .await
    .expect("replay scoped restriction");
    let control_api::platform::PrivacyRequestCreationReply::Completed {
        body: replay_body, ..
    } = replay
    else {
        panic!("replay must complete")
    };
    assert_eq!(replay_body.id, request_id);

    let access_id = Uuid::new_v4();
    let access = validate_privacy_request_creation(CreatePrivacyRequest {
        request_type: "access".into(),
        workshop_ids: Some(vec![workshop]),
    })
    .expect("validate scoped access");
    authorize_privacy_request_creation(&mutations, &subject, &access)
        .await
        .expect("preflight scoped access");
    assert!(matches!(
        create_privacy_request(
            &mutations,
            &subject,
            access,
            PrivacyRequestCreationCommand {
                idempotency_key: "privacy-request-access".into(),
                request_id: access_id,
                correlation_id: Uuid::new_v4(),
            },
        )
        .await,
        Ok(control_api::platform::PrivacyRequestCreationReply::Completed { .. })
    ));
    let access_holds: i64 = sqlx::query_scalar(
        "select count(*) from control.processing_holds where data_subject_request_id=$1",
    )
    .bind(access_id)
    .fetch_one(fixture.store.pool())
    .await
    .expect("count access holds");
    assert_eq!(access_holds, 0);

    let global_id = Uuid::new_v4();
    let global = validate_privacy_request_creation(CreatePrivacyRequest {
        request_type: "restriction".into(),
        workshop_ids: None,
    })
    .expect("validate global restriction");
    authorize_privacy_request_creation(&mutations, &subject, &global)
        .await
        .expect("preflight global restriction");
    assert!(matches!(
        create_privacy_request(
            &mutations,
            &subject,
            global,
            PrivacyRequestCreationCommand {
                idempotency_key: "privacy-request-global".into(),
                request_id: global_id,
                correlation_id: Uuid::new_v4(),
            },
        )
        .await,
        Ok(control_api::platform::PrivacyRequestCreationReply::Completed { .. })
    ));
    let global_holds: i64 = sqlx::query_scalar(
        "select count(*) from control.processing_holds where data_subject_request_id=$1 and workshop_id is null",
    )
    .bind(global_id)
    .fetch_one(fixture.store.pool())
    .await
    .expect("count global restriction holds");
    assert_eq!(global_holds, 1);

    let stale = validate_privacy_request_creation(CreatePrivacyRequest {
        request_type: "access".into(),
        workshop_ids: Some(vec![workshop]),
    })
    .expect("validate stale scope");
    authorize_privacy_request_creation(&mutations, &subject, &stale)
        .await
        .expect("preflight before revocation");
    sqlx::query("update control.memberships set status='revoked',revoked_at=now(),authority_epoch=authority_epoch+1 where workshop_id=$1 and user_id=$2")
        .bind(workshop).bind(subject.user_id).execute(fixture.store.pool()).await.expect("revoke membership after preflight");
    assert!(matches!(
        create_privacy_request(
            &mutations,
            &subject,
            stale,
            PrivacyRequestCreationCommand {
                idempotency_key: "privacy-request-stale-scope".into(),
                request_id: Uuid::new_v4(),
                correlation_id: Uuid::new_v4()
            }
        )
        .await,
        Err(PlatformError::Forbidden)
    ));
    let stale_effects: i64 = sqlx::query_scalar(
        "select count(*) from control.commands where idempotency_key='privacy-request-stale-scope'",
    )
    .fetch_one(fixture.store.pool())
    .await
    .expect("count stale scope effects");
    assert_eq!(stale_effects, 0);

    sqlx::query("create function public.reject_privacy_request_audit() returns trigger language plpgsql as 'begin raise exception ''forced privacy request audit failure''; end'")
        .execute(fixture.store.pool()).await.expect("install privacy-request audit failure function");
    sqlx::query("create trigger reject_privacy_request_audit before insert on control.audit_events for each row when (new.action='privacy.request.create') execute function public.reject_privacy_request_audit()")
        .execute(fixture.store.pool()).await.expect("install privacy-request audit failure trigger");
    let failed_id = Uuid::new_v4();
    let unscoped = validate_privacy_request_creation(CreatePrivacyRequest {
        request_type: "restriction".into(),
        workshop_ids: None,
    })
    .expect("validate unscoped restriction");
    authorize_privacy_request_creation(&mutations, &subject, &unscoped)
        .await
        .expect("preflight unscoped restriction");
    assert!(
        create_privacy_request(
            &mutations,
            &subject,
            unscoped,
            PrivacyRequestCreationCommand {
                idempotency_key: "privacy-request-late-failure".into(),
                request_id: failed_id,
                correlation_id: Uuid::new_v4()
            }
        )
        .await
        .is_err()
    );
    let failed_effects: (i64, i64, i64) = sqlx::query_as(
        "select (select count(*) from control.data_subject_requests where id=$1),
                (select count(*) from control.processing_holds where data_subject_request_id=$1),
                (select count(*) from control.commands where idempotency_key='privacy-request-late-failure')"
    ).bind(failed_id).fetch_one(fixture.store.pool()).await.expect("prove privacy-request rollback");
    assert_eq!(failed_effects, (0, 0, 0));
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn retention_run_is_atomic_replayable_traceable_and_revalidates_authority() {
    let fixture = fixture().await;
    let overview = PlatformOverviewStore::new(fixture.store.clone());
    let mutations = control_persistence::api_platform::PlatformMutationStore::new(
        fixture.store.clone(),
        fixture.tenant_store.clone(),
    );
    let principal = Principal {
        user_id: Uuid::new_v4(),
        issuer: "https://identity.example.test".into(),
        subject: "retention-reviewer".into(),
        email: "retention-reviewer@example.test".into(),
        recent_strong_authentication: true,
    };
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(principal.user_id)
        .bind(&principal.email)
        .execute(fixture.store.pool())
        .await
        .expect("insert retention reviewer");
    let backup_admin = Uuid::new_v4();
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(backup_admin)
        .bind(format!("retention-admin-{backup_admin}@example.test"))
        .execute(fixture.store.pool())
        .await
        .expect("insert retention backup administrator");
    sqlx::query("insert into control.platform_role_assignments(id,user_id,role,granted_by,grant_reason_code) values($1,$2,'technical_admin',$2,'test')")
        .bind(Uuid::new_v4()).bind(backup_admin).execute(fixture.store.pool()).await.expect("insert required technical administrator");
    let role_id = Uuid::new_v4();
    sqlx::query("insert into control.platform_role_assignments(id,user_id,role,granted_by,grant_reason_code) values($1,$2,'privacy_reviewer',$2,'test')")
        .bind(role_id).bind(principal.user_id).execute(fixture.store.pool()).await.expect("insert retention authority");
    sqlx::query("insert into control.retention_policy_versions(version,status,policy,policy_digest,controller_ref,created_at) values(71,'draft','{}',concat('sha256:',repeat('7',64)),'controller:test',now())")
        .execute(fixture.store.pool()).await.expect("insert draft retention policy");
    let authority = authorize(&overview, &principal, PlatformPermission::RunRetention)
        .await
        .expect("mint retention authority");
    let key = "retention-dry-run".to_owned();
    let run_id = Uuid::new_v4();
    let correlation_id = Uuid::new_v4();
    let trace_parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_owned();
    let first = create_retention_run(
        &mutations,
        &authority,
        validate_retention_run(
            &principal,
            CreateRetentionRun {
                policy_version: 71,
                dry_run: true,
            },
        )
        .expect("validate retention dry run"),
        RetentionRunCommand {
            idempotency_key: key.clone(),
            run_id,
            correlation_id,
            trace_context: control_persistence::W3cTraceContext {
                trace_parent: Some(trace_parent.clone()),
                trace_state: Some("vendor=retention".into()),
            },
        },
    )
    .await
    .expect("create retention dry run");
    assert_eq!(first.status, 202);
    assert_eq!(first.body.id, Some(run_id));
    let operation_id = first.body.operation_id.expect("retention operation id");
    let durable: (i64, i64, i64, Option<String>, Option<String>) = sqlx::query_as(
        "select (select count(*) from control.retention_runs where id=$1 and operation_id=$2),
         (select count(*) from control.audit_events where target_id=$3 and action='privacy.retention.start' and correlation_id=$4),
         (select count(*) from control.commands where scope='platform:privacy:retention' and command_kind='privacy.retention.start' and state='completed' and response_status=202 and result_ref is null and operation_id=$2),
         (select trace_parent from control.operations where id=$2),
         (select trace_state from control.operations where id=$2)"
    ).bind(run_id).bind(operation_id).bind(run_id.to_string()).bind(correlation_id)
        .fetch_one(fixture.store.pool()).await.expect("read retention effects");
    assert_eq!(
        durable,
        (1, 1, 1, Some(trace_parent), Some("vendor=retention".into()))
    );
    let replay = create_retention_run(
        &mutations,
        &authority,
        validate_retention_run(
            &principal,
            CreateRetentionRun {
                policy_version: 71,
                dry_run: true,
            },
        )
        .expect("validate replay"),
        RetentionRunCommand {
            idempotency_key: key,
            run_id: Uuid::new_v4(),
            correlation_id: Uuid::new_v4(),
            trace_context: control_persistence::W3cTraceContext::default(),
        },
    )
    .await
    .expect("replay retention dry run");
    assert_eq!(replay.body.id, first.body.id);
    assert_eq!(replay.body.operation_id, first.body.operation_id);
    assert!(matches!(
        create_retention_run(
            &mutations,
            &authority,
            validate_retention_run(
                &principal,
                CreateRetentionRun {
                    policy_version: 71,
                    dry_run: false
                },
            )
            .expect("validate live draft run"),
            RetentionRunCommand {
                idempotency_key: "retention-live-draft".into(),
                run_id: Uuid::new_v4(),
                correlation_id: Uuid::new_v4(),
                trace_context: control_persistence::W3cTraceContext::default()
            },
        )
        .await,
        Err(PlatformError::Conflict(
            "live retention requires an approved policy version"
        ))
    ));
    let rejected_policy_effects: i64 = sqlx::query_scalar(
        "select count(*) from control.commands where idempotency_key='retention-live-draft'",
    )
    .fetch_one(fixture.store.pool())
    .await
    .expect("count draft live effects");
    assert_eq!(rejected_policy_effects, 0);
    sqlx::query("insert into control.retention_policy_versions(version,status,policy,policy_digest,controller_ref,approval_ref,approved_by,approved_at,created_at) values(72,'approved','{}',concat('sha256:',repeat('8',64)),'controller:test','approval:test',$1,now(),now())")
        .bind(backup_admin).execute(fixture.store.pool()).await.expect("insert approved retention policy");
    let live_id = Uuid::new_v4();
    let live = create_retention_run(
        &mutations,
        &authority,
        validate_retention_run(
            &principal,
            CreateRetentionRun {
                policy_version: 72,
                dry_run: false,
            },
        )
        .expect("validate live run"),
        RetentionRunCommand {
            idempotency_key: "retention-live".into(),
            run_id: live_id,
            correlation_id: Uuid::new_v4(),
            trace_context: control_persistence::W3cTraceContext::default(),
        },
    )
    .await
    .expect("create live retention run");
    assert_eq!(
        (live.body.id, live.body.dry_run),
        (Some(live_id), Some(false))
    );
    sqlx::query("create function public.reject_retention_audit() returns trigger language plpgsql as 'begin raise exception ''forced retention audit failure''; end'")
        .execute(fixture.store.pool()).await.expect("install retention audit failure function");
    sqlx::query("create trigger reject_retention_audit before insert on control.audit_events for each row when (new.action='privacy.retention.start') execute function public.reject_retention_audit()")
        .execute(fixture.store.pool()).await.expect("install retention audit failure trigger");
    let failed_id = Uuid::new_v4();
    assert!(
        create_retention_run(
            &mutations,
            &authority,
            validate_retention_run(
                &principal,
                CreateRetentionRun {
                    policy_version: 71,
                    dry_run: true
                }
            )
            .expect("validate failed run"),
            RetentionRunCommand {
                idempotency_key: "retention-late-failure".into(),
                run_id: failed_id,
                correlation_id: Uuid::new_v4(),
                trace_context: control_persistence::W3cTraceContext::default()
            },
        )
        .await
        .is_err()
    );
    let failed_effects: (i64, i64, i64) = sqlx::query_as(
        "select (select count(*) from control.retention_runs where id=$1),
                (select count(*) from control.commands where idempotency_key='retention-late-failure'),
                (select count(*) from control.operations where payload->>'retention_run_id'=$2)",
    ).bind(failed_id).bind(failed_id.to_string()).fetch_one(fixture.store.pool()).await
        .expect("prove late retention rollback");
    assert_eq!(failed_effects, (0, 0, 0));
    sqlx::query("drop trigger reject_retention_audit on control.audit_events")
        .execute(fixture.store.pool())
        .await
        .expect("remove retention audit failure trigger");
    sqlx::query("drop function public.reject_retention_audit()")
        .execute(fixture.store.pool())
        .await
        .expect("remove retention audit failure function");
    sqlx::query("update control.platform_role_assignments set revoked_at=now(),revoked_by=$2,revoke_reason_code='test',version=version+1 where id=$1")
        .bind(role_id).bind(principal.user_id).execute(fixture.store.pool()).await.expect("revoke retention authority");
    assert!(matches!(
        create_retention_run(
            &mutations,
            &authority,
            validate_retention_run(
                &principal,
                CreateRetentionRun {
                    policy_version: 71,
                    dry_run: true
                }
            )
            .expect("validate rejected run"),
            RetentionRunCommand {
                idempotency_key: "retention-revoked".into(),
                run_id: Uuid::new_v4(),
                correlation_id: Uuid::new_v4(),
                trace_context: control_persistence::W3cTraceContext::default()
            },
        )
        .await,
        Err(PlatformError::Forbidden)
    ));
    let rejected_effects: i64 = sqlx::query_scalar(
        "select count(*) from control.commands where idempotency_key='retention-revoked'",
    )
    .fetch_one(fixture.store.pool())
    .await
    .expect("count rejected retention effects");
    assert_eq!(rejected_effects, 0);
    fixture.cleanup().await;
}

#[derive(sqlx::FromRow)]
struct StoredPublication {
    manifest_digest: String,
    source_commit: String,
    odoo_subject_digest: String,
    extension_subject_digest: String,
    addon_versions: serde_json::Value,
    schema_epoch: i64,
    change_class: String,
    signature_bundle_ref: String,
    extension_signature_ref: String,
    sbom_ref: String,
    manifest: serde_json::Value,
    publication_request_digest: Vec<u8>,
}

impl Fixture {
    async fn cleanup(self) {
        drop(self.store);
        drop(self.tenant_store);
        sqlx::query(
            "select pg_terminate_backend(pid) from pg_stat_activity
             where datname=$1 and pid<>pg_backend_pid()",
        )
        .bind(&self.database_name)
        .execute(&self.admin)
        .await
        .expect("terminate platform test clients");
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "drop database \"{}\"",
            self.database_name
        )))
        .execute(&self.admin)
        .await
        .expect("drop platform test database");
    }
}

async fn fixture() -> Fixture {
    let admin_url = std::env::var("CONTROL_TEST_ADMIN_URL")
        .expect("disposable PostgreSQL admin URL for platform workflow test");
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(&admin_url)
        .await
        .expect("connect admin database");
    let database_name = format!("api_platform_{}", Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "create database \"{database_name}\""
    )))
    .execute(&admin)
    .await
    .expect("create platform test database");
    let slash = admin_url.rfind('/').expect("admin URL database path");
    let database_url = format!("{}{database_name}", &admin_url[..=slash]);
    let store = Store::connect(&database_url)
        .await
        .expect("connect platform test database");
    let tenant_store = control_persistence::TenantStore::connect(&database_url)
        .await
        .expect("connect tenant platform test database");
    let mut migrator = sqlx::migrate!("../../migrations");
    migrator.dangerous_set_table_name("public._sqlx_migrations");
    migrator
        .run(store.pool())
        .await
        .expect("migrate platform test database");
    Fixture {
        store,
        tenant_store,
        admin,
        database_name,
    }
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn processor_task_acknowledgement_is_atomic_replayable_and_exactly_authorized() {
    let fixture = fixture().await;
    let overview = PlatformOverviewStore::new(fixture.store.clone());
    let mutations = control_persistence::api_platform::PlatformMutationStore::new(
        fixture.store.clone(),
        fixture.tenant_store.clone(),
    );
    let reviewer = Principal {
        user_id: Uuid::new_v4(),
        issuer: "https://identity.example.test".into(),
        subject: "processor-task-reviewer".into(),
        email: "processor-task-reviewer@example.test".into(),
        recent_strong_authentication: true,
    };
    let subject_id = Uuid::new_v4();
    for (id, email) in [
        (reviewer.user_id, reviewer.email.as_str()),
        (subject_id, "processor-task-subject@example.test"),
    ] {
        sqlx::query("insert into control.users(id,email) values($1,$2)")
            .bind(id)
            .bind(email)
            .execute(fixture.store.pool())
            .await
            .expect("insert processor-task user");
    }
    sqlx::query("insert into control.platform_role_assignments(id,user_id,role,granted_by,grant_reason_code) values($1,$2,'technical_admin',$2,'test')")
        .bind(Uuid::new_v4())
        .bind(reviewer.user_id)
        .execute(fixture.store.pool())
        .await
        .expect("insert required technical administrator");
    let role_id = Uuid::new_v4();
    sqlx::query("insert into control.platform_role_assignments(id,user_id,role,granted_by,grant_reason_code) values($1,$2,'privacy_reviewer',$2,'test')")
        .bind(role_id)
        .bind(reviewer.user_id)
        .execute(fixture.store.pool())
        .await
        .expect("insert processor-task reviewer authority");
    let request_id = Uuid::new_v4();
    sqlx::query("insert into control.data_subject_requests(id,subject_user_id,request_type) values($1,$2,'access')")
        .bind(request_id)
        .bind(subject_id)
        .execute(fixture.store.pool())
        .await
        .expect("insert processor-task request");
    let task_ids = [Uuid::new_v4(), Uuid::new_v4()];
    for (task_id, processor) in [
        (task_ids[0], "mail_vendor"),
        (task_ids[1], "storage_vendor"),
    ] {
        sqlx::query("insert into control.data_subject_processor_tasks(id,data_subject_request_id,processor_key,action) values($1,$2,$3,'export')")
            .bind(task_id)
            .bind(request_id)
            .bind(processor)
            .execute(fixture.store.pool())
            .await
            .expect("insert processor task");
    }
    let authority = authorize(&overview, &reviewer, PlatformPermission::ReviewPrivacy)
        .await
        .expect("mint processor-task authority");
    let view_authority = authorize(&overview, &reviewer, PlatformPermission::ViewPlatform)
        .await
        .expect("mint substituted view authority");
    let substituted = validate_processor_task_acknowledgement(
        &reviewer,
        task_ids[0],
        ProcessorTaskAcknowledgement {
            state: "acknowledged".into(),
            evidence_ref: "processor:receipt".into(),
        },
    )
    .expect("validate substituted acknowledgement");
    assert!(matches!(
        acknowledge_processor_task(
            &mutations,
            &view_authority,
            substituted,
            ProcessorTaskAcknowledgementCommand {
                idempotency_key: "processor-task-substituted".into(),
                expected_version: 1,
                correlation_id: Uuid::new_v4(),
            },
        )
        .await,
        Err(PlatformError::Forbidden)
    ));
    let acknowledgement = validate_processor_task_acknowledgement(
        &reviewer,
        task_ids[0],
        ProcessorTaskAcknowledgement {
            state: "acknowledged".into(),
            evidence_ref: "processor:receipt".into(),
        },
    )
    .expect("validate acknowledgement");
    let key = format!("processor-task-{}", task_ids[0]);
    let outcome = acknowledge_processor_task(
        &mutations,
        &authority,
        acknowledgement,
        ProcessorTaskAcknowledgementCommand {
            idempotency_key: key.clone(),
            expected_version: 1,
            correlation_id: Uuid::new_v4(),
        },
    )
    .await
    .expect("acknowledge processor task");
    assert_eq!((outcome.status, outcome.version), (200, 2));
    assert_eq!(
        outcome.body,
        serde_json::json!({"id":task_ids[0],"state":"acknowledged","version":2})
    );
    assert_eq!(
        sqlx::query_as::<_, (String, Option<String>, Option<String>, i64)>(
            "select state,acknowledgement_ref,safe_error_class,version from control.data_subject_processor_tasks where id=$1",
        )
        .bind(task_ids[0])
        .fetch_one(fixture.store.pool())
        .await
        .expect("read acknowledged processor task"),
        (
            "acknowledged".into(),
            Some("processor:receipt".into()),
            None,
            2,
        )
    );
    let counts = sqlx::query_as::<_, (i64, i64)>(
        "select (select count(*) from control.commands where scope=$1),
                (select count(*) from control.audit_events where action='privacy.processor_task.acknowledge' and target_id=$2)",
    )
    .bind(format!("platform:privacy:processor-task:{}", task_ids[0]))
    .bind(task_ids[0].to_string())
    .fetch_one(fixture.store.pool())
    .await
    .expect("count processor-task effects");
    assert_eq!(counts, (1, 1));

    let replay = validate_processor_task_acknowledgement(
        &reviewer,
        task_ids[0],
        ProcessorTaskAcknowledgement {
            state: "acknowledged".into(),
            evidence_ref: "processor:receipt".into(),
        },
    )
    .expect("validate acknowledgement replay");
    let replayed = acknowledge_processor_task(
        &mutations,
        &authority,
        replay,
        ProcessorTaskAcknowledgementCommand {
            idempotency_key: key.clone(),
            expected_version: 1,
            correlation_id: Uuid::new_v4(),
        },
    )
    .await
    .expect("replay acknowledgement");
    assert_eq!(
        (replayed.status, replayed.version, replayed.body),
        (outcome.status, outcome.version, outcome.body)
    );
    assert_eq!(
        sqlx::query_as::<_, (i64, i64)>(
            "select (select count(*) from control.commands where scope=$1),
                    (select count(*) from control.audit_events where action='privacy.processor_task.acknowledge' and target_id=$2)",
        )
        .bind(format!("platform:privacy:processor-task:{}", task_ids[0]))
        .bind(task_ids[0].to_string())
        .fetch_one(fixture.store.pool())
        .await
        .expect("count replay effects"),
        counts
    );

    let stale = validate_processor_task_acknowledgement(
        &reviewer,
        task_ids[0],
        ProcessorTaskAcknowledgement {
            state: "acknowledged".into(),
            evidence_ref: "processor:second-receipt".into(),
        },
    )
    .expect("validate stale acknowledgement");
    assert!(matches!(
        acknowledge_processor_task(
            &mutations,
            &authority,
            stale,
            ProcessorTaskAcknowledgementCommand {
                idempotency_key: format!("processor-task-stale-{}", task_ids[0]),
                expected_version: 1,
                correlation_id: Uuid::new_v4(),
            },
        )
        .await,
        Err(PlatformError::PreconditionFailed(
            "If-Match is stale or task is already final"
        ))
    ));
    assert_eq!(
        sqlx::query_scalar::<_, i64>("select count(*) from control.commands")
            .fetch_one(fixture.store.pool())
            .await
            .expect("count commands after stale rollback"),
        1
    );

    sqlx::query("update control.platform_role_assignments set revoked_at=now(),revoked_by=$2,revoke_reason_code='test',version=version+1 where id=$1")
        .bind(role_id)
        .bind(reviewer.user_id)
        .execute(fixture.store.pool())
        .await
        .expect("revoke processor-task authority");
    let revoked = validate_processor_task_acknowledgement(
        &reviewer,
        task_ids[1],
        ProcessorTaskAcknowledgement {
            state: "not_applicable".into(),
            evidence_ref: "processor:outside-scope".into(),
        },
    )
    .expect("validate acknowledgement after authority minting");
    assert!(matches!(
        acknowledge_processor_task(
            &mutations,
            &authority,
            revoked,
            ProcessorTaskAcknowledgementCommand {
                idempotency_key: "processor-task-revoked".into(),
                expected_version: 1,
                correlation_id: Uuid::new_v4(),
            },
        )
        .await,
        Err(PlatformError::Forbidden)
    ));
    assert_eq!(
        sqlx::query_as::<_, (String, i64)>(
            "select state,version from control.data_subject_processor_tasks where id=$1",
        )
        .bind(task_ids[1])
        .fetch_one(fixture.store.pool())
        .await
        .expect("read task after revoked authority"),
        ("pending".into(), 1)
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("select count(*) from control.commands")
            .fetch_one(fixture.store.pool())
            .await
            .expect("count commands after authority rejection"),
        1
    );
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn privacy_incident_creation_and_assessment_are_atomic_and_replayable() {
    let fixture = fixture().await;
    let overview = PlatformOverviewStore::new(fixture.store.clone());
    let mutations = control_persistence::api_platform::PlatformMutationStore::new(
        fixture.store.clone(),
        fixture.tenant_store.clone(),
    );
    let assessor = Principal {
        user_id: Uuid::new_v4(),
        issuer: "https://identity.example.test".into(),
        subject: "incident-assessor".into(),
        email: "incident-assessor@example.test".into(),
        recent_strong_authentication: true,
    };
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(assessor.user_id)
        .bind(&assessor.email)
        .execute(fixture.store.pool())
        .await
        .expect("insert incident assessor");
    sqlx::query("insert into control.platform_role_assignments(id,user_id,role,granted_by,grant_reason_code) values($1,$2,'technical_admin',$2,'test')")
        .bind(Uuid::new_v4()).bind(assessor.user_id).execute(fixture.store.pool()).await
        .expect("insert required technical administrator");
    let role_id = Uuid::new_v4();
    sqlx::query("insert into control.platform_role_assignments(id,user_id,role,granted_by,grant_reason_code) values($1,$2,'security_responder',$2,'test')")
        .bind(role_id).bind(assessor.user_id).execute(fixture.store.pool()).await
        .expect("insert incident authority");
    let respond = authorize(&overview, &assessor, PlatformPermission::RespondSecurity)
        .await
        .expect("mint incident-create authority");
    let view = authorize(&overview, &assessor, PlatformPermission::ViewPlatform)
        .await
        .expect("mint substituted view authority");
    let workshop = Uuid::new_v4();
    sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,'Incident scope','Europe/Paris')")
        .bind(workshop).bind(format!("incident-{}", workshop.simple()))
        .execute(fixture.store.pool()).await.expect("insert incident workshop scope");
    let discovered_at = time::OffsetDateTime::now_utc();
    let creation = |workshops| CreatePrivacyIncident {
        discovered_at,
        affected_categories: vec!["contact".into()],
        affected_workshop_ids: Some(workshops),
        estimated_subject_count: Some(7),
        containment_state: "investigating".into(),
        risk_level: Some("undetermined".into()),
    };
    let substituted_id = Uuid::new_v4();
    assert!(matches!(
        create_privacy_incident(
            &mutations,
            &view,
            validate_privacy_incident_creation(creation(vec![workshop])).unwrap(),
            PrivacyIncidentCreationCommand {
                idempotency_key: "incident-create-substituted".into(),
                incident_id: substituted_id,
                correlation_id: Uuid::new_v4()
            }
        )
        .await,
        Err(PlatformError::Forbidden)
    ));
    let unknown_id = Uuid::new_v4();
    assert!(matches!(
        create_privacy_incident(
            &mutations,
            &respond,
            validate_privacy_incident_creation(creation(vec![Uuid::new_v4()])).unwrap(),
            PrivacyIncidentCreationCommand {
                idempotency_key: "incident-create-unknown".into(),
                incident_id: unknown_id,
                correlation_id: Uuid::new_v4()
            }
        )
        .await,
        Err(PlatformError::Validation(
            "an affected workshop does not exist"
        ))
    ));
    let created_id = Uuid::new_v4();
    let create_key = format!("incident-create-{created_id}");
    let create_correlation = Uuid::new_v4();
    let created = create_privacy_incident(
        &mutations,
        &respond,
        validate_privacy_incident_creation(creation(vec![workshop])).unwrap(),
        PrivacyIncidentCreationCommand {
            idempotency_key: create_key.clone(),
            incident_id: created_id,
            correlation_id: create_correlation,
        },
    )
    .await
    .expect("create privacy incident");
    assert_eq!((created.status, created.version), (201, 1));
    assert_eq!(
        sqlx::query_as::<_,(Vec<Uuid>,String,i64,String,Option<i32>,Option<serde_json::Value>,Option<String>,Uuid)>(
            "select i.affected_workshop_ids,i.containment_state,i.version,c.state,c.response_status,c.response_body,c.result_ref,
                    (select correlation_id from control.audit_events where action='privacy.incident.create' and target_id=i.id::text)
               from control.privacy_incidents i join control.commands c on c.idempotency_key=$1 where i.id=$2")
            .bind(&create_key).bind(created_id).fetch_one(fixture.store.pool()).await.unwrap(),
        (vec![workshop],"investigating".into(),1,"completed".into(),Some(201),Some(created.body.clone()),None,create_correlation)
    );
    let replayed = create_privacy_incident(
        &mutations,
        &respond,
        validate_privacy_incident_creation(creation(vec![workshop])).unwrap(),
        PrivacyIncidentCreationCommand {
            idempotency_key: create_key,
            incident_id: Uuid::new_v4(),
            correlation_id: Uuid::new_v4(),
        },
    )
    .await
    .expect("replay incident creation");
    assert_eq!(replayed.body, created.body);
    sqlx::query("create function public.reject_incident_create_audit() returns trigger language plpgsql as 'begin raise exception ''forced incident create audit failure''; end'")
        .execute(fixture.store.pool()).await.unwrap();
    sqlx::query("create trigger reject_incident_create_audit before insert on control.audit_events for each row when (new.action='privacy.incident.create') execute function public.reject_incident_create_audit()")
        .execute(fixture.store.pool()).await.unwrap();
    let failed_id = Uuid::new_v4();
    assert!(
        create_privacy_incident(
            &mutations,
            &respond,
            validate_privacy_incident_creation(creation(Vec::new())).unwrap(),
            PrivacyIncidentCreationCommand {
                idempotency_key: "incident-create-failed".into(),
                incident_id: failed_id,
                correlation_id: Uuid::new_v4()
            }
        )
        .await
        .is_err()
    );
    assert_eq!(sqlx::query_as::<_,(i64,i64)>("select (select count(*) from control.privacy_incidents where id=$1),(select count(*) from control.commands where idempotency_key='incident-create-failed')")
        .bind(failed_id).fetch_one(fixture.store.pool()).await.unwrap(), (0,0));
    sqlx::query("drop trigger reject_incident_create_audit on control.audit_events")
        .execute(fixture.store.pool())
        .await
        .unwrap();
    sqlx::query("drop function public.reject_incident_create_audit()")
        .execute(fixture.store.pool())
        .await
        .unwrap();
    let incident = Uuid::new_v4();
    sqlx::query("insert into control.privacy_incidents(id,discovered_at,affected_categories,containment_state,risk_level,version,created_by) values($1,now(),array['contact'],'investigating','undetermined',3,$2)")
        .bind(incident).bind(assessor.user_id).execute(fixture.store.pool()).await
        .expect("insert privacy incident");
    let authority = authorize(&overview, &assessor, PlatformPermission::AssessIncident)
        .await
        .expect("mint incident authority");
    let awareness_at = time::OffsetDateTime::now_utc();
    let body = || PrivacyIncidentAssessment {
        controller_awareness_at: Some(awareness_at),
        containment_state: "contained".into(),
        risk_level: "high".into(),
        notification_required: true,
        decision_ref: "assessment:test".into(),
        authority_notification_ref: Some("authority:receipt".into()),
        subject_notification_ref: None,
    };
    let substituted = validate_privacy_incident_assessment(&assessor, incident, body())
        .expect("validate substituted assessment");
    assert!(matches!(
        assess_privacy_incident(
            &mutations,
            &view,
            substituted,
            PrivacyIncidentAssessmentCommand {
                idempotency_key: "incident-substituted".into(),
                expected_version: 3,
                correlation_id: Uuid::new_v4(),
            }
        )
        .await,
        Err(PlatformError::Forbidden)
    ));
    let stale = validate_privacy_incident_assessment(&assessor, incident, body())
        .expect("validate stale assessment");
    assert!(matches!(
        assess_privacy_incident(
            &mutations,
            &authority,
            stale,
            PrivacyIncidentAssessmentCommand {
                idempotency_key: "incident-stale".into(),
                expected_version: 2,
                correlation_id: Uuid::new_v4(),
            }
        )
        .await,
        Err(PlatformError::PreconditionFailed("If-Match is stale"))
    ));
    let correlation = Uuid::new_v4();
    let key = format!("incident-assess-{incident}");
    let assessment = validate_privacy_incident_assessment(&assessor, incident, body())
        .expect("validate incident assessment");
    let outcome = assess_privacy_incident(
        &mutations,
        &authority,
        assessment,
        PrivacyIncidentAssessmentCommand {
            idempotency_key: key.clone(),
            expected_version: 3,
            correlation_id: correlation,
        },
    )
    .await
    .expect("assess privacy incident");
    assert_eq!((outcome.status, outcome.version), (200, 4));
    assert_eq!(
        outcome.body,
        serde_json::json!({
            "id":incident,"containment_state":"contained","notification_required":true,"version":4
        })
    );
    assert_eq!(
        sqlx::query_as::<
            _,
            (
                String,
                String,
                bool,
                String,
                Option<String>,
                i64,
                String,
                Option<i32>,
                Option<serde_json::Value>,
                Option<String>,
                Option<Uuid>,
                Uuid
            ),
        >(
            "select i.containment_state,i.risk_level,i.notification_required,i.decision_ref,
                    i.authority_notification_ref,i.version,c.state,c.response_status,c.response_body,
                    c.result_ref,c.operation_id,
                    (select correlation_id from control.audit_events
                      where action='privacy.incident.assess' and target_id=i.id::text)
               from control.privacy_incidents i join control.commands c on c.idempotency_key=$1
              where i.id=$2",
        )
        .bind(&key)
        .bind(incident)
        .fetch_one(fixture.store.pool())
        .await
        .expect("read atomic incident effects"),
        (
            "contained".into(),
            "high".into(),
            true,
            "assessment:test".into(),
            Some("authority:receipt".into()),
            4,
            "completed".into(),
            Some(200),
            Some(outcome.body.clone()),
            None,
            None,
            correlation
        )
    );
    let replay = validate_privacy_incident_assessment(&assessor, incident, body())
        .expect("validate incident replay");
    let replayed = assess_privacy_incident(
        &mutations,
        &authority,
        replay,
        PrivacyIncidentAssessmentCommand {
            idempotency_key: key,
            expected_version: 3,
            correlation_id: Uuid::new_v4(),
        },
    )
    .await
    .expect("replay incident assessment");
    assert_eq!(replayed.body, outcome.body);
    let rollback_incident = Uuid::new_v4();
    sqlx::query("insert into control.privacy_incidents(id,discovered_at,affected_categories,containment_state,risk_level,created_by) values($1,now(),array['contact'],'investigating','undetermined',$2)")
        .bind(rollback_incident).bind(assessor.user_id).execute(fixture.store.pool()).await
        .expect("insert rollback incident");
    sqlx::query("create function public.reject_incident_assessment_audit() returns trigger language plpgsql as 'begin raise exception ''forced incident audit failure''; end'")
        .execute(fixture.store.pool()).await.expect("install incident audit failure function");
    sqlx::query("create trigger reject_incident_assessment_audit before insert on control.audit_events for each row when (new.action='privacy.incident.assess') execute function public.reject_incident_assessment_audit()")
        .execute(fixture.store.pool()).await.expect("install incident audit failure trigger");
    let failed = validate_privacy_incident_assessment(&assessor, rollback_incident, body())
        .expect("validate forced-failure assessment");
    assert!(
        assess_privacy_incident(
            &mutations,
            &authority,
            failed,
            PrivacyIncidentAssessmentCommand {
                idempotency_key: "incident-forced-failure".into(),
                expected_version: 1,
                correlation_id: Uuid::new_v4(),
            },
        )
        .await
        .is_err()
    );
    assert_eq!(
        sqlx::query_as::<_, (String, i64, i64)>(
            "select containment_state,version,
                    (select count(*) from control.commands where idempotency_key='incident-forced-failure')
               from control.privacy_incidents where id=$1",
        )
        .bind(rollback_incident)
        .fetch_one(fixture.store.pool())
        .await
        .expect("prove late incident rollback"),
        ("investigating".into(), 1, 0)
    );
    sqlx::query("drop trigger reject_incident_assessment_audit on control.audit_events")
        .execute(fixture.store.pool())
        .await
        .expect("remove incident audit failure trigger");
    sqlx::query("drop function public.reject_incident_assessment_audit()")
        .execute(fixture.store.pool())
        .await
        .expect("remove incident audit failure function");
    sqlx::query("update control.platform_role_assignments set revoked_at=now(),revoked_by=$2,revoke_reason_code='test',version=version+1 where id=$1")
        .bind(role_id).bind(assessor.user_id).execute(fixture.store.pool()).await
        .expect("revoke incident authority");
    let other = Uuid::new_v4();
    sqlx::query("insert into control.privacy_incidents(id,discovered_at,affected_categories,containment_state,risk_level,created_by) values($1,now(),array['contact'],'investigating','undetermined',$2)")
        .bind(other).bind(assessor.user_id).execute(fixture.store.pool()).await
        .expect("insert second incident");
    let revoked = validate_privacy_incident_assessment(&assessor, other, body())
        .expect("validate assessment before authority recheck");
    assert!(matches!(
        assess_privacy_incident(
            &mutations,
            &authority,
            revoked,
            PrivacyIncidentAssessmentCommand {
                idempotency_key: "incident-revoked".into(),
                expected_version: 1,
                correlation_id: Uuid::new_v4(),
            }
        )
        .await,
        Err(PlatformError::Forbidden)
    ));
    let revoked_create_id = Uuid::new_v4();
    assert!(matches!(
        create_privacy_incident(
            &mutations,
            &respond,
            validate_privacy_incident_creation(creation(Vec::new())).unwrap(),
            PrivacyIncidentCreationCommand {
                idempotency_key: "incident-create-revoked".into(),
                incident_id: revoked_create_id,
                correlation_id: Uuid::new_v4(),
            }
        )
        .await,
        Err(PlatformError::Forbidden)
    ));
    assert_eq!(
        sqlx::query_as::<_, (i64, i64)>(
            "select (select count(*) from control.privacy_incidents where id=$1),
                    (select count(*) from control.commands where idempotency_key='incident-create-revoked')",
        )
        .bind(revoked_create_id)
        .fetch_one(fixture.store.pool())
        .await
        .expect("prove revoked creation rollback"),
        (0, 0)
    );
    assert_eq!(
        sqlx::query_as::<_, (String, i64, i64)>(
            "select containment_state,version,
                    (select count(*) from control.commands where idempotency_key='incident-revoked')
               from control.privacy_incidents where id=$1",
        )
        .bind(other)
        .fetch_one(fixture.store.pool())
        .await
        .expect("prove revoked rollback"),
        ("investigating".into(), 1, 0)
    );
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn legal_hold_creation_and_release_are_atomic_replayable_and_exactly_authorized() {
    let fixture = fixture().await;
    let overview = PlatformOverviewStore::new(fixture.store.clone());
    let mutations = control_persistence::api_platform::PlatformMutationStore::new(
        fixture.store.clone(),
        fixture.tenant_store.clone(),
    );
    let reviewer = Principal {
        user_id: Uuid::new_v4(),
        issuer: "https://identity.example.test".into(),
        subject: "legal-hold-reviewer".into(),
        email: "legal-hold-reviewer@example.test".into(),
        recent_strong_authentication: true,
    };
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(reviewer.user_id)
        .bind(&reviewer.email)
        .execute(fixture.store.pool())
        .await
        .expect("insert legal-hold reviewer");
    sqlx::query("insert into control.platform_role_assignments(id,user_id,role,granted_by,grant_reason_code) values($1,$2,'technical_admin',$2,'test')")
        .bind(Uuid::new_v4()).bind(reviewer.user_id).execute(fixture.store.pool()).await
        .expect("insert required technical administrator");
    let role_id = Uuid::new_v4();
    sqlx::query("insert into control.platform_role_assignments(id,user_id,role,granted_by,grant_reason_code) values($1,$2,'privacy_reviewer',$2,'test')")
        .bind(role_id).bind(reviewer.user_id).execute(fixture.store.pool()).await
        .expect("insert legal-hold authority");
    let authority = authorize(&overview, &reviewer, PlatformPermission::ReviewPrivacy)
        .await
        .expect("mint legal-hold creation authority");
    let workshop = Uuid::new_v4();
    sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,'Legal hold scope','Europe/Paris')")
        .bind(workshop).bind(format!("legal-hold-{}", workshop.simple()))
        .execute(fixture.store.pool()).await.expect("insert legal-hold workshop scope");
    let created_hold = Uuid::new_v4();
    let expires_at = time::OffsetDateTime::now_utc() + time::Duration::days(7);
    let creation = validate_legal_hold_creation(
        &reviewer,
        CreateLegalHold {
            datasets: vec!["audit".into()],
            workshop_ids: Some(vec![workshop]),
            subject_user_ids: Some(vec![reviewer.user_id]),
            reason_code: "legal_claim".into(),
            approval_ref: "approval:test".into(),
            expires_at,
        },
    )
    .expect("validate legal-hold creation");
    let creation_key = format!("legal-hold-create-{created_hold}");
    let creation_correlation = Uuid::new_v4();
    let created = create_legal_hold(
        &mutations,
        &authority,
        creation,
        LegalHoldCreationCommand {
            idempotency_key: creation_key.clone(),
            hold_id: created_hold,
            correlation_id: creation_correlation,
        },
    )
    .await
    .expect("create legal hold");
    assert_eq!((created.status, created.version), (201, 1));
    assert_eq!(created.body["id"], created_hold.to_string());
    assert_eq!(
        sqlx::query_as::<_, (serde_json::Value, String, String, Uuid, i64)>(
            "select scope,reason_code,approval_ref,imposed_by,version from control.legal_holds where id=$1",
        )
        .bind(created_hold)
        .fetch_one(fixture.store.pool())
        .await
        .expect("read created legal hold"),
        (
            serde_json::json!({"datasets":["audit"],"workshop_ids":[workshop],"subject_user_ids":[reviewer.user_id]}),
            "legal_claim".into(),
            "approval:test".into(),
            reviewer.user_id,
            1,
        )
    );
    assert_eq!(
        sqlx::query_as::<
            _,
            (
                String,
                Option<i32>,
                Option<serde_json::Value>,
                Option<String>,
                Option<Uuid>,
                Uuid
            ),
        >(
            "select c.state,c.response_status,c.response_body,c.result_ref,c.operation_id,
                    (select correlation_id from control.audit_events
                      where action='privacy.legal_hold.create' and target_id=$2)
               from control.commands c where c.scope='platform:privacy:legal-holds'
                and c.idempotency_key=$1",
        )
        .bind(&creation_key)
        .bind(created_hold.to_string())
        .fetch_one(fixture.store.pool())
        .await
        .expect("read completed legal-hold command"),
        (
            "completed".into(),
            Some(201),
            Some(created.body.clone()),
            None,
            None,
            creation_correlation,
        )
    );
    let replay = validate_legal_hold_creation(
        &reviewer,
        CreateLegalHold {
            datasets: vec!["audit".into()],
            workshop_ids: Some(vec![workshop]),
            subject_user_ids: Some(vec![reviewer.user_id]),
            reason_code: "legal_claim".into(),
            approval_ref: "approval:test".into(),
            expires_at,
        },
    )
    .expect("validate legal-hold creation replay");
    let replayed_creation = create_legal_hold(
        &mutations,
        &authority,
        replay,
        LegalHoldCreationCommand {
            idempotency_key: creation_key,
            hold_id: Uuid::new_v4(),
            correlation_id: Uuid::new_v4(),
        },
    )
    .await
    .expect("replay legal-hold creation");
    assert_eq!(replayed_creation.body, created.body);
    let hold = Uuid::new_v4();
    sqlx::query("insert into control.legal_holds(id,scope,reason_code,approval_ref,imposed_by,expires_at,version) values($1,'{\"datasets\":[\"audit\"]}','legal_claim','approval:test',$2,now()+interval '7 days',4)")
        .bind(hold).bind(reviewer.user_id).execute(fixture.store.pool()).await
        .expect("insert active legal hold");
    let stale_authority = authorize(&overview, &reviewer, PlatformPermission::ReviewPrivacy)
        .await
        .expect("mint legal-hold authority");
    sqlx::query("update control.platform_role_assignments set revoked_at=now(),revoked_by=$2,revoke_reason_code='test',version=version+1 where id=$1")
        .bind(role_id).bind(reviewer.user_id).execute(fixture.store.pool()).await
        .expect("revoke legal-hold authority");
    let revoked = validate_legal_hold_release(
        &reviewer,
        hold,
        ReleaseLegalHold {
            reason_code: "matter_closed".into(),
        },
    )
    .expect("validate release before authority recheck");
    assert!(matches!(
        release_legal_hold(
            &mutations,
            &stale_authority,
            revoked,
            LegalHoldReleaseCommand {
                idempotency_key: "legal-hold-revoked".into(),
                expected_version: 4,
                correlation_id: Uuid::new_v4(),
            },
        )
        .await,
        Err(PlatformError::Forbidden)
    ));
    let revoked_creation_id = Uuid::new_v4();
    let revoked_creation = validate_legal_hold_creation(
        &reviewer,
        CreateLegalHold {
            datasets: vec!["audit".into()],
            workshop_ids: None,
            subject_user_ids: None,
            reason_code: "legal_claim".into(),
            approval_ref: "approval:revoked".into(),
            expires_at,
        },
    )
    .expect("validate creation before authority recheck");
    assert!(matches!(
        create_legal_hold(
            &mutations,
            &stale_authority,
            revoked_creation,
            LegalHoldCreationCommand {
                idempotency_key: "legal-hold-create-revoked".into(),
                hold_id: revoked_creation_id,
                correlation_id: Uuid::new_v4(),
            },
        )
        .await,
        Err(PlatformError::Forbidden)
    ));
    assert_eq!(
        sqlx::query_as::<_, (i64, i64)>(
            "select (select count(*) from control.legal_holds where id=$1),
                    (select count(*) from control.commands where idempotency_key='legal-hold-create-revoked')",
        )
        .bind(revoked_creation_id)
        .fetch_one(fixture.store.pool())
        .await
        .expect("prove revoked creation has no effects"),
        (0, 0)
    );
    sqlx::query("insert into control.platform_role_assignments(id,user_id,role,granted_by,grant_reason_code) values($1,$2,'privacy_reviewer',$2,'test-restored')")
        .bind(Uuid::new_v4()).bind(reviewer.user_id).execute(fixture.store.pool()).await
        .expect("restore legal-hold authority");
    let authority = authorize(&overview, &reviewer, PlatformPermission::ReviewPrivacy)
        .await
        .expect("mint current legal-hold authority");
    for (key, workshops, subjects, expected) in [
        (
            "legal-hold-unknown-workshop",
            vec![Uuid::new_v4()],
            Vec::new(),
            "a scoped workshop does not exist",
        ),
        (
            "legal-hold-unknown-subject",
            Vec::new(),
            vec![Uuid::new_v4()],
            "a scoped subject does not exist",
        ),
    ] {
        let rejected_id = Uuid::new_v4();
        let rejected = validate_legal_hold_creation(
            &reviewer,
            CreateLegalHold {
                datasets: vec!["audit".into()],
                workshop_ids: Some(workshops),
                subject_user_ids: Some(subjects),
                reason_code: "legal_claim".into(),
                approval_ref: "approval:missing-scope".into(),
                expires_at,
            },
        )
        .expect("validate missing-scope creation");
        assert!(matches!(
            create_legal_hold(
                &mutations,
                &authority,
                rejected,
                LegalHoldCreationCommand {
                    idempotency_key: key.into(),
                    hold_id: rejected_id,
                    correlation_id: Uuid::new_v4(),
                },
            )
            .await,
            Err(PlatformError::Validation(message)) if message == expected
        ));
        assert_eq!(
            sqlx::query_as::<_, (i64, i64)>(
                "select (select count(*) from control.legal_holds where id=$1),
                        (select count(*) from control.commands where idempotency_key=$2)",
            )
            .bind(rejected_id)
            .bind(key)
            .fetch_one(fixture.store.pool())
            .await
            .expect("prove missing scope rollback"),
            (0, 0)
        );
    }
    sqlx::query("create function public.reject_legal_hold_audit() returns trigger language plpgsql as 'begin raise exception ''forced legal hold audit failure''; end'")
        .execute(fixture.store.pool()).await.expect("install legal-hold audit failure function");
    sqlx::query("create trigger reject_legal_hold_audit before insert on control.audit_events for each row when (new.action='privacy.legal_hold.create') execute function public.reject_legal_hold_audit()")
        .execute(fixture.store.pool()).await.expect("install legal-hold audit failure trigger");
    let failed_id = Uuid::new_v4();
    let failed = validate_legal_hold_creation(
        &reviewer,
        CreateLegalHold {
            datasets: vec!["audit".into()],
            workshop_ids: None,
            subject_user_ids: None,
            reason_code: "legal_claim".into(),
            approval_ref: "approval:forced-failure".into(),
            expires_at,
        },
    )
    .expect("validate forced-failure creation");
    assert!(
        create_legal_hold(
            &mutations,
            &authority,
            failed,
            LegalHoldCreationCommand {
                idempotency_key: "legal-hold-create-forced-failure".into(),
                hold_id: failed_id,
                correlation_id: Uuid::new_v4(),
            },
        )
        .await
        .is_err()
    );
    assert_eq!(
        sqlx::query_as::<_, (i64, i64)>(
            "select (select count(*) from control.legal_holds where id=$1),
                    (select count(*) from control.commands where idempotency_key='legal-hold-create-forced-failure')",
        )
        .bind(failed_id)
        .fetch_one(fixture.store.pool())
        .await
        .expect("prove late legal-hold rollback"),
        (0, 0)
    );
    sqlx::query("drop trigger reject_legal_hold_audit on control.audit_events")
        .execute(fixture.store.pool())
        .await
        .expect("remove legal-hold audit failure trigger");
    sqlx::query("drop function public.reject_legal_hold_audit()")
        .execute(fixture.store.pool())
        .await
        .expect("remove legal-hold audit failure function");
    let stale = validate_legal_hold_release(
        &reviewer,
        hold,
        ReleaseLegalHold {
            reason_code: "matter_closed".into(),
        },
    )
    .expect("validate stale release");
    assert!(matches!(
        release_legal_hold(
            &mutations,
            &authority,
            stale,
            LegalHoldReleaseCommand {
                idempotency_key: "legal-hold-stale".into(),
                expected_version: 3,
                correlation_id: Uuid::new_v4(),
            },
        )
        .await,
        Err(PlatformError::PreconditionFailed(
            "If-Match is stale or hold is already released"
        ))
    ));
    let correlation = Uuid::new_v4();
    let key = format!("legal-hold-{hold}");
    let release = validate_legal_hold_release(
        &reviewer,
        hold,
        ReleaseLegalHold {
            reason_code: "matter_closed".into(),
        },
    )
    .expect("validate legal-hold release");
    let outcome = release_legal_hold(
        &mutations,
        &authority,
        release,
        LegalHoldReleaseCommand {
            idempotency_key: key.clone(),
            expected_version: 4,
            correlation_id: correlation,
        },
    )
    .await
    .expect("release legal hold");
    assert_eq!((outcome.status, outcome.version), (200, 5));
    assert_eq!(
        outcome.body,
        serde_json::json!({"id":hold,"released":true,"version":5})
    );
    assert_eq!(
        sqlx::query_as::<_, (bool, Option<Uuid>, Option<String>, i64, Uuid)>(
            "select h.released_at is not null,h.released_by,h.release_reason_code,h.version,
                    (select correlation_id from control.audit_events
                      where action='privacy.legal_hold.release' and target_id=$1)
               from control.legal_holds h where h.id=$2",
        )
        .bind(hold.to_string())
        .bind(hold)
        .fetch_one(fixture.store.pool())
        .await
        .expect("read legal-hold release effects"),
        (
            true,
            Some(reviewer.user_id),
            Some("matter_closed".into()),
            5,
            correlation,
        )
    );
    let replay = validate_legal_hold_release(
        &reviewer,
        hold,
        ReleaseLegalHold {
            reason_code: "matter_closed".into(),
        },
    )
    .expect("validate legal-hold replay");
    let replayed = release_legal_hold(
        &mutations,
        &authority,
        replay,
        LegalHoldReleaseCommand {
            idempotency_key: key,
            expected_version: 4,
            correlation_id: Uuid::new_v4(),
        },
    )
    .await
    .expect("replay legal-hold release");
    assert_eq!(
        (replayed.status, replayed.version, replayed.body),
        (outcome.status, outcome.version, outcome.body)
    );
    assert_eq!(
        sqlx::query_as::<_, (i64, i64)>(
            "select (select count(*) from control.commands where scope=$1),
                    (select count(*) from control.audit_events where action='privacy.legal_hold.release' and target_id=$2)",
        )
        .bind(format!("platform:privacy:legal-hold:{hold}"))
        .bind(hold.to_string())
        .fetch_one(fixture.store.pool())
        .await
        .expect("count replay-stable legal-hold effects"),
        (1, 1)
    );
    fixture.cleanup().await;
}

fn publication_manifest(
    release_id: &str,
    registry_version: u32,
    include_registry_module: bool,
) -> serde_json::Value {
    let digest = |character: char| format!("sha256:{}", character.to_string().repeat(64));
    let evidence = |character: char| {
        let subject = digest(character);
        serde_json::json!({"reference":format!("registry.example/evidence@{subject}"),"subject_digest":subject,"sha256_digest":digest('f')})
    };
    let platform = serde_json::json!({"os":"linux","architecture":"amd64"});
    let runtime_subject = digest('1');
    let runtime_manifest = digest('2');
    let runtime_config = digest('3');
    let extension_subject = digest('4');
    let extension_manifest = digest('5');
    let extension_config = digest('6');
    let payload = digest('7');
    let qualified = serde_json::json!({"official_source_ref":format!("docker.io/library/odoo@{runtime_subject}"),"deployment_ref":format!("docker.io/library/odoo@{runtime_subject}"),"subject_digest":runtime_subject,"subject_kind":"image_index","platform":platform,"manifest_digest":runtime_manifest,"config_digest":runtime_config});
    let addons = if include_registry_module {
        serde_json::json!({"mb_control_bridge":"19.0.1.0.0"})
    } else {
        serde_json::json!({})
    };
    let pair_input = serde_json::json!({"runtime":qualified,"extension":{"subject_digest":extension_subject,"manifest_digest":extension_manifest,"config_digest":extension_config},"payload_digest":payload,"bridge_contract_digest":digest('8'),"addon_versions":addons,"qualification_result":"passed"});
    let qualification = format!(
        "sha256:{:x}",
        Sha256::digest(serde_jcs::to_vec(&pair_input).expect("canonical pair fixture"))
    );
    serde_json::json!({
        "schema_version":2,"release_id":release_id,"source_commit":"a".repeat(40),"built_at":"2026-09-06T12:00:00Z",
        "odoo_runtime":{"official_source_ref":format!("docker.io/library/odoo@{runtime_subject}"),"deployment_ref":format!("docker.io/library/odoo@{runtime_subject}"),"subject_digest":runtime_subject,"subject_kind":"image_index","version":"19.0","platforms":[{"platform":platform,"manifest_digest":runtime_manifest,"config_digest":runtime_config,"evidence":{"sbom":evidence('9'),"vulnerability_report":evidence('a'),"scanner":"syft/grype pinned","advisory_snapshot_at":"2026-09-06T12:00:00Z","policy_digest":digest('b'),"sbom_kind":"observed","capability_checks_digest":digest('c')}}]},
        "extension_bundle":{"oci_ref":format!("registry.example/extension@{extension_subject}"),"subject_digest":extension_subject,"subject_kind":"image_index","platforms":[{"platform":platform,"manifest_digest":extension_manifest,"config_digest":extension_config,"payload_digest":payload,"python_implementation":"cpython","python_abi":"cp312","python_platform":"linux_x86_64","dependency_inventory_digest":digest('d'),"lock_file_digest":digest('e'),"qualified_odoo_runtime":qualified,"signature":evidence('b'),"sbom":evidence('c'),"vulnerability_report":evidence('d')}]},
        "pair_qualifications":[{"platform":platform,"odoo_manifest_digest":runtime_manifest,"extension_manifest_digest":extension_manifest,"payload_digest":payload,"qualification_result":"passed","qualification_digest":qualification}],
        "addons":addons,"locked_dependencies":[],"upgradeable_from":[],"database_runtime_compatibility":{},"bridge_contract":"mb_control/v1","bridge_contract_digest":digest('8'),"schema_epoch":1,"change_class":"A","required_postconditions":["registry_load","health"],"capability_registry_version":registry_version,"admission_signature":evidence('e')
    })
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn release_publication_is_atomic_replayable_and_rejects_substitution() {
    let fixture = fixture().await;
    let mutations = control_persistence::api_platform::PlatformMutationStore::new(
        fixture.store.clone(),
        fixture.tenant_store.clone(),
    );
    let release_id = format!(
        "odoo-2026.09.06-{}",
        &Uuid::new_v4().simple().to_string()[..12]
    );
    let key = format!("publish-{release_id}");
    let counts = || async {
        sqlx::query_as::<_, (i64, i64)>(
            "select (select count(*) from control.application_releases),
                    (select count(*) from control.audit_events where action='release.publish')",
        )
        .fetch_one(fixture.store.pool())
        .await
        .expect("read publication counts")
    };
    let mut invalid = publication_manifest(&release_id, 1, true);
    invalid["schema_version"] = serde_json::json!(99);
    assert!(matches!(
        publish_release(
            &mutations,
            invalid,
            ReleasePublicationCommand {
                idempotency_key: "invalid-manifest".into(),
                correlation_id: Uuid::new_v4(),
            },
        )
        .await,
        Err(PlatformError::Validation(
            "application release manifest is invalid"
        ))
    ));
    assert_eq!(counts().await, (0, 0));
    assert!(matches!(
        publish_release(
            &mutations,
            publication_manifest(&release_id, 2, true),
            ReleasePublicationCommand {
                idempotency_key: "unknown-registry".into(),
                correlation_id: Uuid::new_v4(),
            },
        )
        .await,
        Err(PlatformError::Validation(
            "application release names an unknown capability registry version"
        ))
    ));
    assert_eq!(counts().await, (0, 0));
    sqlx::query("insert into control.capability_registry_versions(version,source_digest,active) values(1,$1,true)")
        .bind(format!("sha256:{}", "1".repeat(64))).execute(fixture.store.pool()).await
        .expect("insert publication registry version");
    sqlx::query("insert into control.capability_registry_entries(registry_version,capability_key,odoo_modules,minimum_release,enforcement_adapter) values(1,'documents',array['mb_control_bridge'],'19.0.1.0.0','odoo_modules')")
        .execute(fixture.store.pool()).await.expect("insert publication registry entry");
    assert!(matches!(
        publish_release(
            &mutations,
            publication_manifest(&release_id, 1, false),
            ReleasePublicationCommand {
                idempotency_key: "missing-module".into(),
                correlation_id: Uuid::new_v4(),
            },
        )
        .await,
        Err(PlatformError::Validation(
            "application release does not contain every registry Odoo module"
        ))
    ));
    assert_eq!(counts().await, (0, 0));
    let manifest = publication_manifest(&release_id, 1, true);
    let first = publish_release(
        &mutations,
        manifest.clone(),
        ReleasePublicationCommand {
            idempotency_key: key.clone(),
            correlation_id: Uuid::new_v4(),
        },
    )
    .await
    .expect("publish release");
    assert_eq!(first.status, 201);
    assert_eq!(first.body["id"], release_id);
    assert_eq!(first.body["replayed"], false);
    assert_eq!(first.body["status"], "preflighting");
    assert_eq!(first.body["version"], 2);
    let parsed: control_domain::release::ApplicationReleaseManifest =
        serde_json::from_value(manifest.clone()).expect("valid publication fixture");
    let semantic = serde_json::to_value(&parsed).expect("serialize publication fixture");
    let expected_manifest_digest = format!(
        "sha256:{:x}",
        Sha256::digest(serde_jcs::to_vec(&parsed).expect("canonical manifest fixture"))
    );
    let expected_request_digest =
        control_persistence::api_commands::request_digest(&semantic).expect("request digest");
    let stored: StoredPublication = sqlx::query_as(
        "select manifest_digest,source_commit,odoo_subject_digest,extension_subject_digest,
                addon_versions,schema_epoch,change_class,signature_bundle_ref,extension_signature_ref,
                sbom_ref,manifest,publication_request_digest
           from control.application_releases where id=$1",
    )
    .bind(&release_id)
    .fetch_one(fixture.store.pool())
    .await
    .expect("read mapped publication");
    assert_eq!(stored.manifest_digest, expected_manifest_digest);
    assert_eq!(stored.source_commit, parsed.source_commit);
    assert_eq!(
        stored.odoo_subject_digest,
        parsed.odoo_runtime.subject_digest
    );
    assert_eq!(
        stored.extension_subject_digest,
        parsed.extension_bundle.subject_digest
    );
    assert_eq!(stored.addon_versions, serde_json::json!(parsed.addons));
    assert_eq!(stored.schema_epoch, 1);
    assert_eq!(stored.change_class, "A");
    assert_eq!(
        stored.signature_bundle_ref,
        parsed.admission_signature.reference
    );
    assert_eq!(
        stored.extension_signature_ref,
        parsed.extension_bundle.platforms[0].signature.reference
    );
    assert_eq!(
        stored.sbom_ref,
        parsed.odoo_runtime.platforms[0].evidence.sbom.reference
    );
    assert_eq!(stored.manifest, semantic);
    assert_eq!(stored.publication_request_digest, expected_request_digest);
    let replay = publish_release(
        &mutations,
        manifest.clone(),
        ReleasePublicationCommand {
            idempotency_key: key.clone(),
            correlation_id: Uuid::new_v4(),
        },
    )
    .await
    .expect("replay publication");
    assert_eq!(replay.status, 200);
    assert_eq!(replay.body["replayed"], true);
    assert_eq!(replay.body["status"], "preflighting");
    assert_eq!(replay.body["version"], 2);
    let preflight: (i64, i64, bool) = sqlx::query_as(
        "select (select count(*) from control.operations where payload->>'release_id'=$1 and payload->>'phase'='preflight'),
                (select count(*) from control.audit_events where target_id=$1 and action='release.preflight'),
                (select requested_by is null from control.operations where payload->>'release_id'=$1 and payload->>'phase'='preflight')",
    )
    .bind(&release_id)
    .fetch_one(fixture.store.pool())
    .await
    .expect("read automatic preflight");
    assert_eq!(preflight, (1, 1, true));
    let accepted_counts = counts().await;
    assert_eq!(accepted_counts, (1, 1));
    let mut substituted = manifest;
    substituted["source_commit"] = serde_json::json!("b".repeat(40));
    assert!(matches!(
        publish_release(
            &mutations,
            substituted,
            ReleasePublicationCommand {
                idempotency_key: key,
                correlation_id: Uuid::new_v4(),
            },
        )
        .await,
        Err(PlatformError::Conflict(
            "release identity or idempotency key was already used for another manifest"
        ))
    ));
    assert_eq!(counts().await, accepted_counts);
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn existing_release_candidates_are_automatically_scheduled_once() {
    check_automatic_release_readiness(false).await;
}

#[tokio::test]
#[ignore = "requires disposable CONTROL_TEST_ADMIN_URL with control_api/control_release_worker roles"]
async fn automatic_release_readiness_obeys_runtime_role_grants() {
    check_automatic_release_readiness(true).await;
}

async fn release_role_store(fixture: &Fixture, role: &'static str) -> Store {
    let admin_url = std::env::var("CONTROL_TEST_ADMIN_URL").expect("test admin URL");
    let slash = admin_url.rfind('/').expect("database URL path");
    let database_url = format!("{}{}", &admin_url[..=slash], fixture.database_name);
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .after_connect(move |connection, _| {
            Box::pin(async move {
                sqlx::query("select set_config('role',$1,false)")
                    .bind(role)
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect(&database_url)
        .await
        .expect("connect restricted test role");
    Store::from_existing_pool(pool)
}

async fn check_automatic_release_readiness(runtime_roles: bool) {
    let fixture = fixture().await;
    let worker_store = if runtime_roles {
        release_role_store(&fixture, "control_release_worker").await
    } else {
        fixture.store.clone()
    };
    let release_id = format!(
        "odoo-2026.09.06-{}",
        &Uuid::new_v4().simple().to_string()[..12]
    );
    sqlx::query(
        "insert into control.application_releases(
         id,source_commit,odoo_version,odoo_subject_digest,extension_subject_digest,
         odoo_runtime,extension_bundle,pair_qualifications,manifest_digest,addon_versions,
         compatibility,bridge_contract,schema_epoch,change_class,required_postconditions,
         manifest,signature_bundle_ref,extension_signature_ref,sbom_ref,published_at,
         publication_idempotency_key,publication_request_digest)
         values($1,$2,'19.0',$3,$3,'{}','{}','[{}]',$3,'{}','{}','>=3.2.0,<4.0.0',1,
         'A','[]','{}','oci://signature','oci://extension-signature','oci://sbom',now(),$1,$4)",
    )
    .bind(&release_id)
    .bind("a".repeat(40))
    .bind(format!("sha256:{}", "a".repeat(64)))
    .bind(vec![7_u8; 32])
    .execute(fixture.store.pool())
    .await
    .expect("insert legacy candidate");
    let trace = control_persistence::W3cTraceContext {
        trace_parent: Some("00-0123456789abcdef0123456789abcdef-0123456789abcdef-01".into()),
        trace_state: None,
    };
    let (first, concurrent) = tokio::join!(
        control_persistence::worker_release::schedule_candidate_preflights(
            &worker_store,
            trace.clone()
        ),
        control_persistence::worker_release::schedule_candidate_preflights(
            &worker_store,
            trace.clone()
        ),
    );
    assert_eq!(
        first.expect("first scheduler") + concurrent.expect("second scheduler"),
        1
    );
    assert_eq!(
        control_persistence::worker_release::schedule_candidate_preflights(
            &worker_store,
            trace.clone()
        )
        .await
        .expect("repeat scheduler"),
        0,
    );
    let scheduled: (String, i64, String, Option<String>, i64) = sqlx::query_as(
        "select r.status,r.version,o.queue,o.trace_parent,
                (select count(*) from control.audit_events where target_id=r.id and action='release.preflight')
         from control.application_releases r join control.operations o
         on o.payload->>'release_id'=r.id where r.id=$1",
    )
    .bind(&release_id)
    .fetch_one(fixture.store.pool())
    .await
    .expect("read scheduled candidate");
    assert_eq!(
        scheduled,
        (
            "preflighting".into(),
            2,
            "release-adoption".into(),
            trace.trace_parent,
            1
        )
    );
    control_persistence::worker_release::preflight_targets(&worker_store)
        .await
        .expect("worker readiness inputs");
    if runtime_roles {
        let workshop_id = Uuid::new_v4();
        sqlx::query("insert into control.workshops(id,slug,display_name,time_zone,status) values($1,$2,'Release role check','Europe/Paris','active')")
            .bind(workshop_id).bind(format!("role-{}", workshop_id.simple()))
            .execute(fixture.store.pool()).await.expect("populate role visibility fixture");
        sqlx::query("insert into control.odoo_databases(id,workshop_id,kind,database_ref,public_hostname,label,state,routable) values($1,$2,'primary',$3,$4,'Primary','ready',true)")
            .bind(Uuid::new_v4()).bind(workshop_id).bind(format!("mb_{}", workshop_id.simple()))
            .bind(format!("{}.example.test", workshop_id.simple()))
            .execute(fixture.store.pool()).await.expect("populate role database fixture");
        let worker_targets = control_persistence::worker_release::preflight_targets(&worker_store)
            .await
            .expect("worker sees populated fleet");
        assert_eq!(worker_targets.tenants.len(), 1);
        assert_eq!(worker_targets.tenants[0].workshop_id, workshop_id);
        let api_store = release_role_store(&fixture, "control_api").await;
        let api_inputs: serde_json::Value =
            sqlx::query_scalar("select control.release_readiness_inputs()")
                .fetch_one(api_store.pool())
                .await
                .expect("API adoption readiness inputs");
        assert_eq!(api_inputs, worker_targets.readiness_inputs);
        let overview = PlatformOverviewStore::new(api_store.clone());
        assert_eq!(
            overview
                .releases()
                .await
                .expect("API release summaries")
                .len(),
            1
        );
        assert!(
            overview
                .release(&release_id)
                .await
                .expect("API release detail")
                .is_some()
        );
        api_store.pool().close().await;
    }
    assert_initial_preflight_receipt_reuse(&fixture.store, &worker_store, &release_id).await;
    worker_store.pool().close().await;
    fixture.cleanup().await;
}

async fn assert_initial_preflight_receipt_reuse(
    store: &Store,
    read_store: &Store,
    release_id: &str,
) {
    use control_persistence::worker_release::prepared_initial_receipt_exists;

    let digest = format!("sha256:{}", "a".repeat(64));
    let driver_id = Uuid::new_v4();
    let evidence = serde_json::json!({
        "driver_operation_id":driver_id,"driver_fence_token":1,
        "release_id":release_id,"manifest_digest":digest,
        "provenance_verified":true,"runtime_inspection_verified":true,
    });
    let operation_id: Uuid =
        sqlx::query_scalar("select id from control.operations where payload->>'release_id'=$1")
            .bind(release_id)
            .fetch_one(store.pool())
            .await
            .expect("scheduled operation");
    sqlx::query(
        "insert into control.deployment_driver_operations(
         id,idempotency_key,action,request_digest,state,response,control_operation_id,
         control_operation_attempt,control_operation_lease_owner,target_key)
         values($1,$2,'release',$3,'succeeded',$4,$5,1,'test',$6)",
    )
    .bind(driver_id)
    .bind(format!("release-initial:{release_id}"))
    .bind("0".repeat(64))
    .bind(serde_json::json!({"evidence":evidence}))
    .bind(operation_id)
    .bind(format!("initial/{release_id}"))
    .execute(store.pool())
    .await
    .expect("successful initial driver receipt");
    sqlx::query(
        "insert into control.runtime_release_slots(
         runtime_key,slot,release_id,state,odoo_subject_digest,odoo_manifest_digest,
         odoo_config_digest,extension_subject_digest,extension_manifest_digest,
         extension_config_digest,payload_digest,extension_volume,pair_qualification_digest,
         bridge_contract_digest,installed_addon_versions,started_at,verified_at,evidence)
         values('shared-odoo','blue',$1,'prepared',$2,$2,$2,$2,$2,$2,$2,
         'mb-ext-aaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb',$2,$2,'{}',now(),now(),$3)",
    )
    .bind(release_id)
    .bind(&digest)
    .bind(&evidence)
    .execute(store.pool())
    .await
    .expect("prepared initial slot");
    assert!(
        !prepared_initial_receipt_exists(read_store, release_id, &digest)
            .await
            .expect("unfinished check")
    );
    sqlx::query("update control.operations set state='succeeded',checkpoint=$2 where id=$1")
        .bind(operation_id)
        .bind(serde_json::json!({"manifest_digest":digest,"verified":{"manifest":true,"oci_digest_bound":true}}))
        .execute(store.pool()).await.expect("successful immutable checks");
    assert!(
        prepared_initial_receipt_exists(read_store, release_id, &digest)
            .await
            .expect("verified reuse")
    );
    assert!(
        !prepared_initial_receipt_exists(read_store, release_id, "sha256:wrong")
            .await
            .expect("manifest mismatch")
    );
    sqlx::query("update control.runtime_release_slots set evidence=evidence || '{\"drifted\":true}'::jsonb,version=version+1 where release_id=$1")
        .bind(release_id).execute(store.pool()).await.expect("change slot evidence");
    assert!(
        !prepared_initial_receipt_exists(read_store, release_id, &digest)
            .await
            .expect("receipt mismatch")
    );
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn platform_role_grant_is_validated_atomic_replayable_and_exactly_authorized() {
    let fixture = fixture().await;
    let admin = Principal {
        user_id: Uuid::new_v4(),
        issuer: "https://identity.example.test".into(),
        subject: "role-admin".into(),
        email: "role-admin@example.test".into(),
        recent_strong_authentication: true,
    };
    let target = Uuid::new_v4();
    sqlx::query("insert into control.users(id,email) values($1,$2),($3,$4)")
        .bind(admin.user_id)
        .bind(&admin.email)
        .bind(target)
        .bind("role-target@example.test")
        .execute(fixture.store.pool())
        .await
        .expect("insert role actors");
    sqlx::query("insert into control.platform_role_assignments(id,user_id,role,granted_by,grant_reason_code) values($1,$2,'technical_admin',$2,'test')")
        .bind(Uuid::new_v4()).bind(admin.user_id).execute(fixture.store.pool()).await
        .expect("insert technical administrator");
    assert!(matches!(
        validate_platform_role_grant(
            &Principal {
                recent_strong_authentication: false,
                ..admin.clone()
            },
            PlatformRoleGrant {
                user_id: target,
                role: "release_operator".into(),
                reason_code: "operations".into(),
            },
        ),
        Err(PlatformError::Precondition(_))
    ));
    assert!(matches!(
        validate_platform_role_grant(
            &admin,
            PlatformRoleGrant {
                user_id: target,
                role: "owner".into(),
                reason_code: "operations".into(),
            },
        ),
        Err(PlatformError::Validation("unknown platform role"))
    ));
    let overview_store = PlatformOverviewStore::new(fixture.store.clone());
    let mutations = control_persistence::api_platform::PlatformMutationStore::new(
        fixture.store.clone(),
        fixture.tenant_store.clone(),
    );
    let authority = authorize(
        &overview_store,
        &admin,
        PlatformPermission::AdministerPlatform,
    )
    .await
    .expect("mint platform administration authority");
    let key = format!("grant-{target}");
    let assignment_id = Uuid::new_v4();
    let validated = validate_platform_role_grant(
        &admin,
        PlatformRoleGrant {
            user_id: target,
            role: "release_operator".into(),
            reason_code: "operations".into(),
        },
    )
    .expect("validate role grant");
    let first = grant_platform_role(
        &mutations,
        &authority,
        validated,
        PlatformRoleGrantCommand {
            idempotency_key: key.clone(),
            assignment_id,
            correlation_id: Uuid::new_v4(),
        },
    )
    .await
    .expect("grant platform role");
    assert_eq!(first.status, 201);
    assert_eq!(first.body["id"], assignment_id.to_string());
    assert_eq!(first.body["user_id"], target.to_string());
    let replay_grant = validate_platform_role_grant(
        &admin,
        PlatformRoleGrant {
            user_id: target,
            role: "release_operator".into(),
            reason_code: "operations".into(),
        },
    )
    .expect("validate replay");
    let replay = grant_platform_role(
        &mutations,
        &authority,
        replay_grant,
        PlatformRoleGrantCommand {
            idempotency_key: key.clone(),
            assignment_id: Uuid::new_v4(),
            correlation_id: Uuid::new_v4(),
        },
    )
    .await
    .expect("replay role grant");
    assert_eq!(replay.status, first.status);
    assert_eq!(replay.body, first.body);
    let counts = || async {
        sqlx::query_as::<_, (i64, i64, i64)>(
            "select (select count(*) from control.platform_role_assignments where user_id=$1 and role='release_operator'),
                    (select count(*) from control.commands where command_kind='platform.role.grant'),
                    (select count(*) from control.audit_events where action='platform.role.grant')",
        )
        .bind(target)
        .fetch_one(fixture.store.pool())
        .await
        .expect("read role-grant counts")
    };
    assert_eq!(counts().await, (1, 1, 1));
    let substituted = validate_platform_role_grant(
        &admin,
        PlatformRoleGrant {
            user_id: target,
            role: "auditor".into(),
            reason_code: "audit".into(),
        },
    )
    .expect("validate substituted grant");
    assert!(matches!(
        grant_platform_role(
            &mutations,
            &authority,
            substituted,
            PlatformRoleGrantCommand {
                idempotency_key: key,
                assignment_id: Uuid::new_v4(),
                correlation_id: Uuid::new_v4(),
            },
        )
        .await,
        Err(PlatformError::Conflict(
            "Idempotency-Key was already used for another request"
        ))
    ));
    assert_eq!(counts().await, (1, 1, 1));
    let duplicate = validate_platform_role_grant(
        &admin,
        PlatformRoleGrant {
            user_id: target,
            role: "release_operator".into(),
            reason_code: "operations".into(),
        },
    )
    .expect("validate duplicate");
    assert!(matches!(
        grant_platform_role(
            &mutations,
            &authority,
            duplicate,
            PlatformRoleGrantCommand {
                idempotency_key: "duplicate-role-grant".into(),
                assignment_id: Uuid::new_v4(),
                correlation_id: Uuid::new_v4(),
            },
        )
        .await,
        Err(PlatformError::Conflict(
            "this active role is already assigned"
        ))
    ));
    assert_eq!(counts().await, (1, 1, 1));
    let view = authorize(&overview_store, &admin, PlatformPermission::ViewPlatform)
        .await
        .expect("mint view authority");
    let substituted_authority = validate_platform_role_grant(
        &admin,
        PlatformRoleGrant {
            user_id: target,
            role: "auditor".into(),
            reason_code: "audit".into(),
        },
    )
    .expect("validate authority substitution");
    assert!(matches!(
        grant_platform_role(
            &mutations,
            &view,
            substituted_authority,
            PlatformRoleGrantCommand {
                idempotency_key: "wrong-role-authority".into(),
                assignment_id: Uuid::new_v4(),
                correlation_id: Uuid::new_v4(),
            },
        )
        .await,
        Err(PlatformError::Forbidden)
    ));
    assert_eq!(counts().await, (1, 1, 1));
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn platform_role_list_and_revoke_are_authorized_atomic_and_replayable() {
    let fixture = fixture().await;
    let admin = Principal {
        user_id: Uuid::new_v4(),
        issuer: "https://identity.example.test".into(),
        subject: "role-revoke-admin".into(),
        email: "role-revoke-admin@example.test".into(),
        recent_strong_authentication: true,
    };
    let backup_admin = Uuid::new_v4();
    let target = Uuid::new_v4();
    sqlx::query("insert into control.users(id,email) values($1,$2),($3,$4),($5,$6)")
        .bind(admin.user_id)
        .bind(&admin.email)
        .bind(backup_admin)
        .bind("role-revoke-backup@example.test")
        .bind(target)
        .bind("role-revoke-target@example.test")
        .execute(fixture.store.pool())
        .await
        .expect("insert role-revocation actors");
    let admin_assignment = Uuid::new_v4();
    let target_assignment = Uuid::new_v4();
    sqlx::query("insert into control.platform_role_assignments(id,user_id,role,granted_by,grant_reason_code) values($1,$2,'technical_admin',$2,'test'),($3,$4,'technical_admin',$4,'test'),($5,$6,'release_operator',$2,'operations')")
        .bind(admin_assignment)
        .bind(admin.user_id)
        .bind(Uuid::new_v4())
        .bind(backup_admin)
        .bind(target_assignment)
        .bind(target)
        .execute(fixture.store.pool())
        .await
        .expect("insert platform role assignments");
    let overview_store = PlatformOverviewStore::new(fixture.store.clone());
    let mutations = control_persistence::api_platform::PlatformMutationStore::new(
        fixture.store.clone(),
        fixture.tenant_store.clone(),
    );
    let view = authorize(&overview_store, &admin, PlatformPermission::ViewPlatform)
        .await
        .expect("mint platform view authority");
    let listed = platform_roles(&overview_store, &view)
        .await
        .expect("list platform roles");
    let listed_target = listed
        .iter()
        .find(|role| role.id == target_assignment)
        .expect("target role is listed");
    assert_eq!(listed_target.email, "role-revoke-target@example.test");
    assert_eq!(listed_target.version, 1);
    assert_eq!(
        listed_target.etag,
        format!("\"platform-role-{target_assignment}-v1\"")
    );
    assert!(matches!(
        validate_platform_role_revoke(
            &Principal {
                recent_strong_authentication: false,
                ..admin.clone()
            },
            target_assignment,
            PlatformRoleRevoke {
                reason_code: "operations".into()
            }
        ),
        Err(PlatformError::Precondition(_))
    ));
    assert!(matches!(
        validate_platform_role_revoke(
            &admin,
            target_assignment,
            PlatformRoleRevoke {
                reason_code: " ".into()
            }
        ),
        Err(PlatformError::Validation(
            "a bounded reason_code is required"
        ))
    ));
    let authority = authorize(
        &overview_store,
        &admin,
        PlatformPermission::AdministerPlatform,
    )
    .await
    .expect("mint platform administration authority");
    let key = format!("revoke-{target_assignment}");
    let validated = validate_platform_role_revoke(
        &admin,
        target_assignment,
        PlatformRoleRevoke {
            reason_code: "operations".into(),
        },
    )
    .expect("validate role revocation");
    let first = revoke_platform_role(
        &mutations,
        &authority,
        validated,
        PlatformRoleRevokeCommand {
            idempotency_key: key.clone(),
            expected_version: 1,
            correlation_id: Uuid::new_v4(),
        },
    )
    .await
    .expect("revoke platform role");
    assert_eq!(first.status, 200);
    assert_eq!(first.version, 2);
    assert_eq!(first.body["id"], target_assignment.to_string());
    let replay = revoke_platform_role(
        &mutations,
        &authority,
        validate_platform_role_revoke(
            &admin,
            target_assignment,
            PlatformRoleRevoke {
                reason_code: "operations".into(),
            },
        )
        .expect("validate revocation replay"),
        PlatformRoleRevokeCommand {
            idempotency_key: key.clone(),
            expected_version: 1,
            correlation_id: Uuid::new_v4(),
        },
    )
    .await
    .expect("replay platform role revocation");
    assert_eq!(replay.version, first.version);
    assert_eq!(replay.body, first.body);
    let counts = || async {
        sqlx::query_as::<_, (i64, i64, i64, i64)>(
            "select (select count(*) from control.platform_role_assignments where id=$1 and revoked_at is not null and version=2),
                    (select count(*) from control.commands where command_kind='platform.role.revoke'),
                    (select count(*) from control.audit_events where action='platform.role.revoke'),
                    (select count(*) from control.platform_role_assignments where id=$2 and revoked_at is null)",
        )
        .bind(target_assignment)
        .bind(admin_assignment)
        .fetch_one(fixture.store.pool())
        .await
        .expect("read role-revocation counts")
    };
    assert_eq!(counts().await, (1, 1, 1, 1));
    let substitution = revoke_platform_role(
        &mutations,
        &authority,
        validate_platform_role_revoke(
            &admin,
            target_assignment,
            PlatformRoleRevoke {
                reason_code: "security".into(),
            },
        )
        .expect("validate substituted revocation"),
        PlatformRoleRevokeCommand {
            idempotency_key: key,
            expected_version: 1,
            correlation_id: Uuid::new_v4(),
        },
    )
    .await;
    assert!(matches!(
        substitution,
        Err(PlatformError::Conflict(
            "Idempotency-Key was already used for another request"
        ))
    ));
    assert_eq!(counts().await, (1, 1, 1, 1));
    let stale = revoke_platform_role(
        &mutations,
        &authority,
        validate_platform_role_revoke(
            &admin,
            target_assignment,
            PlatformRoleRevoke {
                reason_code: "operations".into(),
            },
        )
        .expect("validate stale revocation"),
        PlatformRoleRevokeCommand {
            idempotency_key: "stale-role-revoke".into(),
            expected_version: 1,
            correlation_id: Uuid::new_v4(),
        },
    )
    .await;
    assert!(matches!(
        stale,
        Err(PlatformError::PreconditionFailed(
            "If-Match is stale or role is already revoked"
        ))
    ));
    assert_eq!(counts().await, (1, 1, 1, 1));

    let second_target_assignment = Uuid::new_v4();
    sqlx::query("insert into control.platform_role_assignments(id,user_id,role,granted_by,grant_reason_code) values($1,$2,'auditor',$3,'audit')")
        .bind(second_target_assignment)
        .bind(target)
        .bind(backup_admin)
        .execute(fixture.store.pool())
        .await
        .expect("insert second target role");
    let wrong_method = revoke_platform_role(
        &mutations,
        &view,
        validate_platform_role_revoke(
            &admin,
            second_target_assignment,
            PlatformRoleRevoke {
                reason_code: "audit".into(),
            },
        )
        .expect("validate wrong-method revocation"),
        PlatformRoleRevokeCommand {
            idempotency_key: "wrong-method-role-revoke".into(),
            expected_version: 1,
            correlation_id: Uuid::new_v4(),
        },
    )
    .await;
    assert!(matches!(wrong_method, Err(PlatformError::Forbidden)));
    sqlx::query("update control.platform_role_assignments set revoked_at=now(),revoked_by=$2,revoke_reason_code='test',version=version+1 where id=$1")
        .bind(admin_assignment)
        .bind(backup_admin)
        .execute(fixture.store.pool())
        .await
        .expect("revoke durable administration authority");
    let lost_authority = revoke_platform_role(
        &mutations,
        &authority,
        validate_platform_role_revoke(
            &admin,
            second_target_assignment,
            PlatformRoleRevoke {
                reason_code: "audit".into(),
            },
        )
        .expect("validate lost-authority revocation"),
        PlatformRoleRevokeCommand {
            idempotency_key: "lost-authority-role-revoke".into(),
            expected_version: 1,
            correlation_id: Uuid::new_v4(),
        },
    )
    .await;
    assert!(matches!(lost_authority, Err(PlatformError::Forbidden)));
    let untouched: (i64, i64, i64) = sqlx::query_as(
        "select (select count(*) from control.platform_role_assignments where id=$1 and revoked_at is null and version=1),
                (select count(*) from control.commands where command_kind='platform.role.revoke'),
                (select count(*) from control.audit_events where action='platform.role.revoke')",
    )
    .bind(second_target_assignment)
    .fetch_one(fixture.store.pool())
    .await
    .expect("verify rejected revocations had no durable effects");
    assert_eq!(untouched, (1, 1, 1));
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn platform_privacy_overview_is_exactly_authorized_and_preserves_projection() {
    let fixture = fixture().await;
    let principal = Principal {
        user_id: Uuid::new_v4(),
        issuer: "https://identity.example.test".into(),
        subject: "privacy-overview-admin".into(),
        email: "privacy-overview-admin@example.test".into(),
        recent_strong_authentication: true,
    };
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(principal.user_id)
        .bind(&principal.email)
        .execute(fixture.store.pool())
        .await
        .expect("insert privacy overview principal");
    sqlx::query("insert into control.platform_role_assignments(id,user_id,role,granted_by,grant_reason_code) values($1,$2,'technical_admin',$2,'test')")
        .bind(Uuid::new_v4())
        .bind(principal.user_id)
        .execute(fixture.store.pool())
        .await
        .expect("insert privacy overview authority");
    sqlx::query("insert into control.retention_policy_versions(version,status,policy,policy_digest,controller_ref,created_at) values(7,'draft','{}',concat('sha256:',repeat('7',64)),'controller:test','2026-09-06T10:00:00Z')")
        .execute(fixture.store.pool())
        .await
        .expect("insert retention policy projection");
    sqlx::query("insert into control.processing_register_versions(version,status,activities,register_digest,controller_ref,created_at) values(8,'draft','[]',concat('sha256:',repeat('8',64)),'controller:test','2026-09-06T10:01:00Z')")
        .execute(fixture.store.pool())
        .await
        .expect("insert processing register projection");
    sqlx::query("insert into control.processor_approvals(id,processing_register_version,provider_key,purpose_key,region,eea,article_28_terms_ref,status) values($1,8,'mail_vendor','transactional_mail','eu-west',true,'terms:test','pending')")
        .bind(Uuid::new_v4())
        .execute(fixture.store.pool())
        .await
        .expect("insert processor projection");
    let incident_id = Uuid::new_v4();
    sqlx::query("insert into control.privacy_incidents(id,discovered_at,affected_categories,containment_state,risk_level,version,created_by) values($1,'2026-09-06T10:02:00Z',array['contact'],'investigating','undetermined',3,$2)")
        .bind(incident_id)
        .bind(principal.user_id)
        .execute(fixture.store.pool())
        .await
        .expect("insert incident projection");
    let hold_id = Uuid::new_v4();
    sqlx::query("insert into control.legal_holds(id,scope,reason_code,approval_ref,imposed_by,imposed_at,expires_at,version) values($1,$2,'legal_claim','approval:test',$3,'2026-09-06T10:03:00Z','2026-10-06T10:03:00Z',4)")
        .bind(hold_id)
        .bind(serde_json::json!({"datasets":["audit"],"workshop_ids":[],"subject_user_ids":[]}))
        .bind(principal.user_id)
        .execute(fixture.store.pool())
        .await
        .expect("insert legal hold projection");
    sqlx::query("update control.privacy_platform_state set controller_ref='controller:test',dpo_ref='dpo:test',dpia_approval_ref='dpia:test',version=version+1 where singleton")
        .execute(fixture.store.pool())
        .await
        .expect("update privacy platform state");

    let overview_store = PlatformOverviewStore::new(fixture.store.clone());
    let administer = authorize(
        &overview_store,
        &principal,
        PlatformPermission::AdministerPlatform,
    )
    .await
    .expect("mint non-view authority");
    assert!(matches!(
        privacy_overview(&overview_store, &administer).await,
        Err(PlatformError::Forbidden)
    ));
    let view = authorize(
        &overview_store,
        &principal,
        PlatformPermission::ViewPlatform,
    )
    .await
    .expect("mint privacy view authority");
    let response = privacy_overview(&overview_store, &view)
        .await
        .expect("read privacy overview through package workflow");

    assert_eq!(
        response.state.controller_ref.as_deref(),
        Some("controller:test")
    );
    assert_eq!(response.state.dpo_ref.as_deref(), Some("dpo:test"));
    assert_eq!(
        response.state.dpia_approval_ref.as_deref(),
        Some("dpia:test")
    );
    assert_eq!(response.state.version, 2);
    assert!(
        time::OffsetDateTime::parse(
            &response.state.updated_at,
            &time::format_description::well_known::Rfc3339,
        )
        .is_ok()
    );
    assert_eq!(response.retention_policies.len(), 1);
    assert_eq!(response.retention_policies[0].version, 7);
    assert_eq!(
        response.retention_policies[0].created_at,
        "2026-09-06T10:00:00Z"
    );
    assert_eq!(response.processing_registers.len(), 1);
    assert_eq!(response.processing_registers[0].version, 8);
    assert_eq!(
        response.processing_registers[0].created_at,
        "2026-09-06T10:01:00Z"
    );
    assert_eq!(response.processors.len(), 1);
    assert_eq!(response.processors[0].provider_key, "mail_vendor");
    assert_eq!(response.processors[0].valid_until, None);
    assert!(response.retention_runs.is_empty());
    assert_eq!(response.incidents.len(), 1);
    assert_eq!(response.incidents[0].id, incident_id);
    assert_eq!(response.incidents[0].discovered_at, "2026-09-06T10:02:00Z");
    assert_eq!(
        response.incidents[0].etag,
        format!("\"privacy-incident-{incident_id}-v3\"")
    );
    assert!(response.processor_tasks.is_empty());
    assert_eq!(response.legal_holds.len(), 1);
    assert_eq!(response.legal_holds[0].scope.datasets, ["audit"]);
    assert_eq!(response.legal_holds[0].imposed_at, "2026-09-06T10:03:00Z");
    assert_eq!(
        response.legal_holds[0].etag,
        format!("\"privacy-legal-hold-{hold_id}-v4\"")
    );
    assert!(response.erasure_restore_replays.is_empty());
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn privacy_request_reads_and_export_claim_preserve_subject_scope_and_expiry() {
    let fixture = fixture().await;
    let subject = Principal {
        user_id: Uuid::new_v4(),
        issuer: "https://identity.example.test".into(),
        subject: "privacy-request-subject".into(),
        email: "privacy-request-subject@example.test".into(),
        recent_strong_authentication: true,
    };
    let other = Principal {
        user_id: Uuid::new_v4(),
        issuer: "https://identity.example.test".into(),
        subject: "privacy-request-other".into(),
        email: "privacy-request-other@example.test".into(),
        recent_strong_authentication: false,
    };
    sqlx::query("insert into control.users(id,email) values($1,$2),($3,$4)")
        .bind(subject.user_id)
        .bind(&subject.email)
        .bind(other.user_id)
        .bind(&other.email)
        .execute(fixture.store.pool())
        .await
        .expect("insert privacy request subjects");
    sqlx::query("insert into control.platform_role_assignments(id,user_id,role,granted_by,grant_reason_code) values($1,$2,'technical_admin',$2,'test')")
        .bind(Uuid::new_v4())
        .bind(subject.user_id)
        .execute(fixture.store.pool())
        .await
        .expect("insert privacy request platform authority");
    let subject_request_id = Uuid::new_v4();
    let other_request_id = Uuid::new_v4();
    sqlx::query("insert into control.data_subject_requests(id,subject_user_id,request_type,status,requested_at,due_at,extended_due_at,extension_notification_ref,version,updated_at) values($1,$2,'access','received','2026-01-01T10:00:00Z','2026-02-01T10:00:00Z','2026-02-10T10:00:00Z','notice:test',3,'2026-01-02T10:00:00Z'),($3,$4,'erasure','received','2026-01-03T10:00:00Z','2026-02-03T10:00:00Z',null,null,2,'2026-01-04T10:00:00Z')")
        .bind(subject_request_id)
        .bind(subject.user_id)
        .bind(other_request_id)
        .bind(other.user_id)
        .execute(fixture.store.pool())
        .await
        .expect("insert privacy requests");
    let export_id = Uuid::new_v4();
    let filename = format!("privacy-export-{export_id}.json");
    sqlx::query("insert into control.data_subject_exports(id,data_subject_request_id,storage_ref,encryption_key_ref,manifest_digest,state,ready_at,expires_at,created_at,nonce,ciphertext,plaintext_size,filename) values($1,$2,'postgres:aead:test','key:test',concat('sha256:',repeat('a',64)),'ready','2026-01-01T11:00:00Z','2026-01-02T11:00:00Z','2026-01-01T10:30:00Z',$3,$4,17,$5)")
        .bind(export_id)
        .bind(subject_request_id)
        .bind(vec![0_u8; 12])
        .bind(vec![1_u8; 17])
        .bind(&filename)
        .execute(fixture.store.pool())
        .await
        .expect("insert expired ready export");

    let store = PlatformOverviewStore::new(fixture.store.clone());
    let administer = authorize(&store, &subject, PlatformPermission::AdministerPlatform)
        .await
        .expect("mint substituted privacy request authority");
    assert!(matches!(
        platform_privacy_requests(&store, &administer).await,
        Err(PlatformError::Forbidden)
    ));
    let mutations = control_persistence::api_platform::PlatformMutationStore::new(
        fixture.store.clone(),
        fixture.tenant_store.clone(),
    );
    assert!(matches!(
        mutations
            .claim_privacy_export(subject_request_id, other.user_id)
            .await,
        Err(control_persistence::api_platform::PlatformMutationError::NotFound)
    ));
    assert!(matches!(
        mutations
            .claim_privacy_export(subject_request_id, subject.user_id)
            .await,
        Err(
            control_persistence::api_platform::PlatformMutationError::Gone(
                "the export is expired, consumed, or unavailable"
            )
        )
    ));
    let expired_claim = sqlx::query_as::<_, (String, Option<Vec<u8>>, Option<Vec<u8>>)>(
        "select state,nonce,ciphertext from control.data_subject_exports where id=$1",
    )
    .bind(export_id)
    .fetch_one(fixture.store.pool())
    .await
    .expect("read durably expired export claim");
    assert_eq!(expired_claim, ("expired".into(), None, None));
    let consumable_export = Uuid::new_v4();
    let consumable_filename = format!("privacy-export-{consumable_export}.json");
    sqlx::query("insert into control.data_subject_exports(id,data_subject_request_id,storage_ref,encryption_key_ref,manifest_digest,state,ready_at,expires_at,created_at,nonce,ciphertext,plaintext_size,filename) values($1,$2,'postgres:aead:test','key:test',concat('sha256:',repeat('b',64)),'ready',now(),now()+interval '1 day',now(),$3,$4,17,$5)")
        .bind(consumable_export).bind(other_request_id).bind(vec![2_u8; 12]).bind(vec![3_u8; 17])
        .bind(&consumable_filename).execute(fixture.store.pool()).await.expect("insert consumable export");
    let claimed = mutations
        .claim_privacy_export(other_request_id, other.user_id)
        .await
        .expect("claim ready export");
    assert_eq!(claimed.export_id, consumable_export);
    assert_eq!(claimed.filename, consumable_filename);
    assert_eq!(claimed.ciphertext, Some(vec![3_u8; 17]));
    let consumed_state: String =
        sqlx::query_scalar("select state from control.data_subject_exports where id=$1")
            .bind(consumable_export)
            .fetch_one(fixture.store.pool())
            .await
            .expect("read consumed export state");
    assert_eq!(consumed_state, "consumed");
    assert!(matches!(
        mutations
            .claim_privacy_export(other_request_id, other.user_id)
            .await,
        Err(control_persistence::api_platform::PlatformMutationError::Gone(_))
    ));
    struct RejectDecrypt;
    impl control_api::platform::PrivacyExportArtifacts for RejectDecrypt {
        fn read(
            &self,
            _export_id: Uuid,
            _storage_ref: &str,
        ) -> Result<Vec<u8>, control_api::platform::PrivacyExportArtifactError> {
            Err(control_api::platform::PrivacyExportArtifactError::Unavailable)
        }
        fn decrypt(
            &self,
            _export_id: Uuid,
            _key_id: &str,
            _nonce: &[u8],
            _ciphertext: &[u8],
        ) -> Result<Vec<u8>, control_api::platform::PrivacyExportArtifactError> {
            Err(control_api::platform::PrivacyExportArtifactError::Authentication)
        }
        fn delete(
            &self,
            _export_id: Uuid,
            _storage_ref: &str,
        ) -> Result<(), control_api::platform::PrivacyExportArtifactError> {
            Ok(())
        }
    }
    let failed_request = Uuid::new_v4();
    let failed_export = Uuid::new_v4();
    sqlx::query("insert into control.data_subject_requests(id,subject_user_id,request_type,status,completed_at) values($1,$2,'access','completed',now())")
        .bind(failed_request).bind(subject.user_id).execute(fixture.store.pool()).await.expect("insert failed-open request");
    sqlx::query("insert into control.data_subject_exports(id,data_subject_request_id,storage_ref,encryption_key_ref,manifest_digest,state,ready_at,expires_at,nonce,ciphertext,plaintext_size,filename) values($1,$2,'postgres:aead:test','key:test',concat('sha256:',repeat('c',64)),'ready',now(),now()+interval '1 day',$3,$4,1,$5)")
        .bind(failed_export).bind(failed_request).bind(vec![4_u8; 12]).bind(vec![5_u8; 17])
        .bind(format!("privacy-export-{failed_export}.json")).execute(fixture.store.pool()).await.expect("insert failed-open export");
    assert!(matches!(
        control_api::platform::consume_privacy_export(
            &mutations,
            &subject,
            failed_request,
            &RejectDecrypt,
        )
        .await,
        Err(PlatformError::StoredContract)
    ));
    let failed_open_state: String =
        sqlx::query_scalar("select state from control.data_subject_exports where id=$1")
            .bind(failed_export)
            .fetch_one(fixture.store.pool())
            .await
            .expect("read failed-open consumed state");
    assert_eq!(failed_open_state, "consumed");
    assert!(matches!(
        mutations
            .claim_privacy_export(failed_request, subject.user_id)
            .await,
        Err(control_persistence::api_platform::PlatformMutationError::Gone(_))
    ));
    let concurrent_request = Uuid::new_v4();
    let concurrent_export = Uuid::new_v4();
    sqlx::query("insert into control.data_subject_requests(id,subject_user_id,request_type,status,completed_at) values($1,$2,'access','completed',now())")
        .bind(concurrent_request).bind(subject.user_id).execute(fixture.store.pool()).await.expect("insert concurrent-claim request");
    sqlx::query("insert into control.data_subject_exports(id,data_subject_request_id,storage_ref,encryption_key_ref,manifest_digest,state,ready_at,expires_at,nonce,ciphertext,plaintext_size,filename) values($1,$2,'postgres:aead:test','key:test',concat('sha256:',repeat('d',64)),'ready',now(),now()+interval '1 day',$3,$4,1,$5)")
        .bind(concurrent_export).bind(concurrent_request).bind(vec![6_u8; 12]).bind(vec![7_u8; 17])
        .bind(format!("privacy-export-{concurrent_export}.json")).execute(fixture.store.pool()).await.expect("insert concurrent-claim export");
    let (left, right) = tokio::join!(
        mutations.claim_privacy_export(concurrent_request, subject.user_id),
        mutations.claim_privacy_export(concurrent_request, subject.user_id),
    );
    assert_eq!(usize::from(left.is_ok()) + usize::from(right.is_ok()), 1);
    assert!(matches!(
        (&left, &right),
        (
            Ok(_),
            Err(control_persistence::api_platform::PlatformMutationError::Gone(_))
        ) | (
            Err(control_persistence::api_platform::PlatformMutationError::Gone(_)),
            Ok(_)
        )
    ));

    let view = authorize(&store, &subject, PlatformPermission::ViewPlatform)
        .await
        .expect("mint privacy request view authority");
    let platform_rows = platform_privacy_requests(&store, &view)
        .await
        .expect("list platform privacy requests");
    assert_eq!(platform_rows.len(), 4);
    assert!(platform_rows.iter().any(|row| row.id == failed_request));
    assert!(platform_rows.iter().any(|row| row.id == concurrent_request));
    assert_eq!(
        platform_rows
            .iter()
            .map(|row| row.id)
            .filter(|id| *id == other_request_id || *id == subject_request_id)
            .collect::<Vec<_>>(),
        [other_request_id, subject_request_id]
    );
    let platform_subject = platform_rows
        .iter()
        .find(|row| row.id == subject_request_id)
        .expect("platform list includes subject request");
    assert_eq!(platform_subject.subject_email, subject.email);
    assert_eq!(platform_subject.requested_at, "2026-01-01T10:00:00Z");
    assert_eq!(platform_subject.due_at, "2026-02-01T10:00:00Z");
    assert_eq!(
        platform_subject.extended_due_at.as_deref(),
        Some("2026-02-10T10:00:00Z")
    );
    assert_eq!(platform_subject.updated_at, "2026-01-02T10:00:00Z");
    let export = platform_subject
        .export
        .as_ref()
        .expect("platform request includes export status");
    assert_eq!(export.id, export_id);
    assert_eq!(export.state, "expired");
    assert_eq!(export.ready_at.as_deref(), Some("2026-01-01T11:00:00Z"));
    assert_eq!(export.expires_at, "2026-01-02T11:00:00Z");
    assert_eq!(export.filename.as_deref(), Some(filename.as_str()));
    assert_eq!(export.plaintext_size, Some(17));
    let purged = sqlx::query_as::<_, (String, Option<Vec<u8>>, Option<Vec<u8>>)>(
        "select state,nonce,ciphertext from control.data_subject_exports where id=$1",
    )
    .bind(export_id)
    .fetch_one(fixture.store.pool())
    .await
    .expect("read purged export state");
    assert_eq!(purged, ("expired".into(), None, None));

    let subject_rows = subject_privacy_requests(&store, &subject)
        .await
        .expect("list subject privacy requests");
    assert_eq!(subject_rows.len(), 3);
    assert!(subject_rows.iter().any(|row| row.id == subject_request_id));
    assert!(subject_rows.iter().any(|row| row.id == failed_request));
    assert!(subject_rows.iter().any(|row| row.id == concurrent_request));
    let detail = subject_privacy_request(&store, &subject, subject_request_id)
        .await
        .expect("read subject privacy request detail");
    assert_eq!(detail.version, 3);
    assert_eq!(
        format!("\"privacy-request-{}-v{}\"", detail.id, detail.version),
        format!("\"privacy-request-{subject_request_id}-v3\"")
    );
    assert!(matches!(
        subject_privacy_request(&store, &subject, other_request_id).await,
        Err(PlatformError::NotFound)
    ));
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn platform_overview_is_package_owned_authorized_and_coherent() {
    let fixture = fixture().await;
    let principal = Principal {
        user_id: Uuid::new_v4(),
        issuer: "https://identity.example.test".into(),
        subject: "operator".into(),
        email: "operator@example.test".into(),
        recent_strong_authentication: true,
    };
    let store = PlatformOverviewStore::new(fixture.store.clone());
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(principal.user_id)
        .bind(&principal.email)
        .execute(fixture.store.pool())
        .await
        .expect("insert platform user");
    sqlx::query("insert into control.platform_role_assignments(id,user_id,role,granted_by,grant_reason_code) values($1,$2,'technical_admin',$2,'test')")
        .bind(Uuid::new_v4())
        .bind(principal.user_id)
        .execute(fixture.store.pool())
        .await
        .expect("insert platform role");
    let view_scope = authorize(&store, &principal, PlatformPermission::ViewPlatform)
        .await
        .expect("view authority");
    let response = overview(&store, &view_scope)
        .await
        .expect("empty platform overview");
    assert_eq!(response.workshops.total, 0);
    assert_eq!(response.users.total, 1);
    assert_eq!(response.operations.queued, 0);
    assert_eq!(response.degraded_services, 0);
    assert!(response.attention.is_empty());
    assert!(
        workshops(&store, &view_scope)
            .await
            .expect("empty workshop listing")
            .is_empty()
    );
    let workshop_id = Uuid::new_v4();
    let workshop_slug = format!("platform-{}", workshop_id.simple());
    sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,'Platform detail','Europe/Paris')")
        .bind(workshop_id).bind(&workshop_slug).execute(fixture.store.pool()).await
        .expect("insert workshop detail fixture");
    sqlx::query("insert into control.memberships(workshop_id,user_id,role) values($1,$2,'owner')")
        .bind(workshop_id)
        .bind(principal.user_id)
        .execute(fixture.store.pool())
        .await
        .expect("insert platform membership");
    sqlx::query("insert into control.service_instances(id,workshop_id,service,base_url,secret_ref) values($1,$2,'paperless','http://paperless:8000','secret/test')")
        .bind(Uuid::new_v4()).bind(workshop_id).execute(fixture.store.pool()).await
        .expect("insert platform service");
    sqlx::query("insert into control.odoo_databases(id,workshop_id,kind,database_ref,public_hostname,label,state,routable) values($1,$2,'primary',$3,$4,'Primary','ready',true)")
        .bind(Uuid::new_v4()).bind(workshop_id).bind(format!("mb_{}", workshop_id.simple()))
        .bind(format!("tenant-{workshop_id}.platform.invalid"))
        .execute(fixture.store.pool()).await.expect("insert primary database");
    let detail = workshop_detail(
        &store,
        &view_scope,
        workshop_id,
        &PlatformServiceOrigins {
            scheme: "https".into(),
            tenant_domain: "platform.invalid".into(),
            tenant_public_port: None,
        },
    )
    .await
    .expect("workshop detail");
    assert_eq!(detail.slug, workshop_slug);
    assert_eq!(detail.members.len(), 1);
    assert_eq!(
        detail.services[0].external_url.as_deref(),
        Some(format!("https://docs-{}.platform.invalid", detail.slug).as_str())
    );
    assert_eq!(
        users(&store, &view_scope)
            .await
            .expect("user listing")
            .len(),
        1
    );
    assert!(
        releases(&store, &view_scope)
            .await
            .expect("empty release listing")
            .is_empty()
    );
    assert!(
        email_deliveries(&store, &view_scope)
            .await
            .expect("empty delivery listing")
            .is_empty()
    );
    assert!(
        operations(
            &store,
            &view_scope,
            PlatformOperationQuery {
                state: None,
                workshop_id: None,
                limit: None,
            },
        )
        .await
        .expect("empty operation listing")
        .is_empty()
    );
    let status = status(&store, &view_scope, "api-test", "schema-test")
        .await
        .expect("empty platform status");
    assert_eq!(status.release.api, "api-test");
    assert_eq!(status.release.schema, "schema-test");
    assert_eq!(status.queues.len(), 9);
    assert_eq!(status.services.len(), 1);
    assert!(status.workers.is_empty());
    assert!(
        audit_events(&store, &view_scope, PlatformAuditQuery { limit: None })
            .await
            .expect("empty audit listing")
            .is_empty()
    );
    assert!(matches!(
        release(&store, &view_scope, "missing").await,
        Err(PlatformError::NotFound)
    ));
    assert!(matches!(
        release_tenants(&store, &view_scope, "missing").await,
        Err(PlatformError::NotFound)
    ));
    assert!(matches!(
        operations(
            &store,
            &view_scope,
            PlatformOperationQuery {
                state: Some("invalid".into()),
                workshop_id: None,
                limit: None,
            },
        )
        .await,
        Err(PlatformError::Validation("invalid operation state"))
    ));

    let fleet_scope = authorize(&store, &principal, PlatformPermission::OperateFleet)
        .await
        .expect("fleet authority");
    let mutations = control_persistence::api_platform::PlatformMutationStore::new(
        fixture.store.clone(),
        fixture.tenant_store.clone(),
    );
    let key = format!("reconcile-{workshop_id}");
    let first = reconcile_workshop(
        &mutations,
        &fleet_scope,
        workshop_id,
        &key,
        "platform.invalid",
        Uuid::new_v4(),
        control_persistence::W3cTraceContext::default(),
    )
    .await
    .expect("admit reconciliation");
    let replay = reconcile_workshop(
        &mutations,
        &fleet_scope,
        workshop_id,
        &key,
        "platform.invalid",
        Uuid::new_v4(),
        control_persistence::W3cTraceContext::default(),
    )
    .await
    .expect("replay reconciliation");
    assert_eq!(first.status, 202);
    assert_eq!(replay.body, first.body);
    assert_eq!(sqlx::query_scalar::<_, i64>("select count(*) from control.operations where kind='tenant.reconcile' and workshop_id=$1")
        .bind(workshop_id).fetch_one(fixture.store.pool()).await.expect("count reconciliation operations"), 1);
    async fn durable_counts(store: &Store) -> (i64, i64, i64) {
        (
            sqlx::query_scalar("select count(*) from control.commands")
                .fetch_one(store.pool())
                .await
                .expect("count commands"),
            sqlx::query_scalar("select count(*) from control.operations")
                .fetch_one(store.pool())
                .await
                .expect("count operations"),
            sqlx::query_scalar("select count(*) from control.audit_events")
                .fetch_one(store.pool())
                .await
                .expect("count audits"),
        )
    }
    let accepted_counts = durable_counts(&fixture.store).await;
    assert!(matches!(
        reconcile_workshop(
            &mutations,
            &fleet_scope,
            Uuid::new_v4(),
            "missing-workshop",
            "platform.invalid",
            Uuid::new_v4(),
            control_persistence::W3cTraceContext::default()
        )
        .await,
        Err(PlatformError::NotFound)
    ));
    assert_eq!(durable_counts(&fixture.store).await, accepted_counts);

    let substituted_key = "substituted-reconcile";
    sqlx::query("insert into control.commands(id,actor_user_id,scope,command_kind,idempotency_key,request_digest) values($1,$2,$3,'tenant.reconcile',$4,$5)")
        .bind(Uuid::new_v4()).bind(principal.user_id).bind(format!("platform:workshop:{workshop_id}"))
        .bind(substituted_key).bind(vec![7_u8; 32]).execute(fixture.store.pool()).await
        .expect("insert substituted command identity");
    let before_substitution = durable_counts(&fixture.store).await;
    assert!(matches!(
        reconcile_workshop(
            &mutations,
            &fleet_scope,
            workshop_id,
            substituted_key,
            "platform.invalid",
            Uuid::new_v4(),
            control_persistence::W3cTraceContext::default()
        )
        .await,
        Err(PlatformError::Conflict(
            "Idempotency-Key was already used for another request"
        ))
    ));
    assert_eq!(durable_counts(&fixture.store).await, before_substitution);

    let backup_admin = Uuid::new_v4();
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(backup_admin)
        .bind(format!("backup-{backup_admin}@example.test"))
        .execute(fixture.store.pool())
        .await
        .expect("insert backup administrator");
    sqlx::query("insert into control.platform_role_assignments(id,user_id,role,granted_by,grant_reason_code) values($1,$2,'technical_admin',$2,'test')")
        .bind(Uuid::new_v4()).bind(backup_admin).execute(fixture.store.pool()).await
        .expect("insert backup administrator role");
    sqlx::query("update control.platform_role_assignments set revoked_at=now(),revoked_by=$1,revoke_reason_code='test',version=version+1 where user_id=$1 and role='technical_admin' and revoked_at is null")
        .bind(principal.user_id).execute(fixture.store.pool()).await.expect("revoke original administrator");
    let before_revoked = durable_counts(&fixture.store).await;
    assert!(matches!(
        reconcile_workshop(
            &mutations,
            &fleet_scope,
            workshop_id,
            "revoked-authority",
            "platform.invalid",
            Uuid::new_v4(),
            control_persistence::W3cTraceContext::default()
        )
        .await,
        Err(PlatformError::Forbidden)
    ));
    assert_eq!(durable_counts(&fixture.store).await, before_revoked);
    assert!(matches!(
        overview(&store, &fleet_scope).await,
        Err(control_api::platform::PlatformError::Forbidden)
    ));
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn workshop_deletion_is_atomic_replayable_and_exactly_authorized() {
    let fixture = fixture().await;
    let principal = Principal {
        user_id: Uuid::new_v4(),
        issuer: "https://identity.example.test".into(),
        subject: "deletion-operator".into(),
        email: "deletion-operator@example.test".into(),
        recent_strong_authentication: true,
    };
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(principal.user_id)
        .bind(&principal.email)
        .execute(fixture.store.pool())
        .await
        .expect("insert deletion operator");
    sqlx::query("insert into control.platform_role_assignments(id,user_id,role,granted_by,grant_reason_code) values($1,$2,'technical_admin',$2,'test')")
        .bind(Uuid::new_v4()).bind(principal.user_id).execute(fixture.store.pool()).await
        .expect("insert deletion authority");
    let workshop_id = Uuid::new_v4();
    let database_id = Uuid::new_v4();
    let slug = format!("delete-{}", workshop_id.simple());
    sqlx::query("insert into control.workshops(id,slug,display_name,time_zone,status) values($1,$2,'Deletion target','Europe/Paris','active')")
        .bind(workshop_id).bind(&slug).execute(fixture.store.pool()).await
        .expect("insert deletion workshop");
    sqlx::query("insert into control.odoo_databases(id,workshop_id,kind,database_ref,public_hostname,label,state,routable) values($1,$2,'primary',$3,$4,'Primary','ready',true)")
        .bind(database_id).bind(workshop_id).bind(format!("mb_{}", database_id.simple()))
        .bind(format!("{database_id}.example.test")).execute(fixture.store.pool()).await
        .expect("insert deletion database");
    let overview_store = PlatformOverviewStore::new(fixture.store.clone());
    let mutations = control_persistence::api_platform::PlatformMutationStore::new(
        fixture.store.clone(),
        fixture.tenant_store.clone(),
    );
    let admin = authorize(
        &overview_store,
        &principal,
        PlatformPermission::AdministerPlatform,
    )
    .await
    .expect("mint deletion authority");
    let confirmed = confirm_workshop_deletion(
        &mutations,
        &principal,
        workshop_id,
        DeleteWorkshopBody {
            confirmation: slug.clone(),
        },
    )
    .await
    .expect("confirm deletion slug");
    let recovery_id = Uuid::new_v4();
    let key = format!("delete-{workshop_id}");
    let first = schedule_workshop_deletion(
        &mutations,
        &admin,
        confirmed,
        WorkshopDeletionCommand {
            idempotency_key: key.clone(),
            expected_version: 1,
            recovery_id,
            correlation_id: Uuid::new_v4(),
            trace_context: control_persistence::W3cTraceContext::default(),
        },
    )
    .await
    .expect("schedule workshop deletion");
    assert_eq!(first.status, 202);
    assert_eq!(first.body["recovery_point_id"], recovery_id.to_string());
    assert_eq!(first.body["retention_days"], 30);
    assert_eq!(first.body["version"], 2);

    let replay_confirmation = confirm_workshop_deletion(
        &mutations,
        &principal,
        workshop_id,
        DeleteWorkshopBody {
            confirmation: slug.clone(),
        },
    )
    .await
    .expect("confirm replay slug");
    let replay = schedule_workshop_deletion(
        &mutations,
        &admin,
        replay_confirmation,
        WorkshopDeletionCommand {
            idempotency_key: key.clone(),
            expected_version: 1,
            recovery_id: Uuid::new_v4(),
            correlation_id: Uuid::new_v4(),
            trace_context: control_persistence::W3cTraceContext::default(),
        },
    )
    .await
    .expect("replay workshop deletion");
    assert_eq!(replay.status, first.status);
    assert_eq!(replay.body, first.body);

    let durable: (String, i64, i64, i64, i64, i64) = sqlx::query_as(
        "select w.status,w.version,
                (select count(*) from control.commands where command_kind='workshop.delete.schedule' and scope=$2),
                (select count(*) from control.operations where workshop_id=$1 and kind='tenant.lifecycle'),
                (select count(*) from control.workshop_recovery_points where workshop_id=$1 and id=$3),
                (select count(*) from control.audit_events where workshop_id=$1 and action='workshop.delete.schedule')
           from control.workshops w where w.id=$1",
    )
    .bind(workshop_id)
    .bind(format!("platform:workshop:{workshop_id}"))
    .bind(recovery_id)
    .fetch_one(fixture.store.pool())
    .await
    .expect("read deletion durable state");
    assert_eq!(durable, ("restricted".into(), 2, 1, 1, 1, 1));
    let deletion: (String, Uuid, Uuid, i64) = sqlx::query_as(
        "select previous_status,operation_id,final_recovery_point_id,
                extract(day from purge_after-requested_at)::bigint
           from control.workshop_deletions where workshop_id=$1",
    )
    .bind(workshop_id)
    .fetch_one(fixture.store.pool())
    .await
    .expect("read deletion record");
    assert_eq!(deletion.0, "active");
    assert_eq!(deletion.2, recovery_id);
    assert_eq!(deletion.3, 30);

    let before_rejections: (i64, i64, i64, i64) = sqlx::query_as(
        "select (select count(*) from control.commands),
                (select count(*) from control.operations),
                (select count(*) from control.workshop_recovery_points),
                (select count(*) from control.audit_events)",
    )
    .fetch_one(fixture.store.pool())
    .await
    .expect("count state before rejection cases");
    let weak_principal = Principal {
        recent_strong_authentication: false,
        ..principal.clone()
    };
    assert!(matches!(
        confirm_workshop_deletion(
            &mutations,
            &weak_principal,
            Uuid::new_v4(),
            DeleteWorkshopBody {
                confirmation: "not-observed".into()
            }
        )
        .await,
        Err(PlatformError::Precondition(
            "recent multi-factor or phishing-resistant authentication is required"
        ))
    ));
    assert!(matches!(
        confirm_workshop_deletion(
            &mutations,
            &principal,
            workshop_id,
            DeleteWorkshopBody {
                confirmation: "wrong-slug".into()
            }
        )
        .await,
        Err(PlatformError::Validation(
            "confirmation must exactly match the workshop slug"
        ))
    ));
    let stale_confirmation = confirm_workshop_deletion(
        &mutations,
        &principal,
        workshop_id,
        DeleteWorkshopBody {
            confirmation: slug.clone(),
        },
    )
    .await
    .expect("confirm stale-version request");
    assert!(matches!(
        schedule_workshop_deletion(
            &mutations,
            &admin,
            stale_confirmation,
            WorkshopDeletionCommand {
                idempotency_key: format!("stale-delete-{workshop_id}"),
                expected_version: 1,
                recovery_id: Uuid::new_v4(),
                correlation_id: Uuid::new_v4(),
                trace_context: control_persistence::W3cTraceContext::default(),
            }
        )
        .await,
        Err(PlatformError::PreconditionFailed("If-Match is stale"))
    ));
    let view_authority = authorize(
        &overview_store,
        &principal,
        PlatformPermission::ViewPlatform,
    )
    .await
    .expect("mint view-only authority");
    let substituted_authority_confirmation = confirm_workshop_deletion(
        &mutations,
        &principal,
        workshop_id,
        DeleteWorkshopBody {
            confirmation: slug.clone(),
        },
    )
    .await
    .expect("confirm authority-substitution request");
    assert!(matches!(
        schedule_workshop_deletion(
            &mutations,
            &view_authority,
            substituted_authority_confirmation,
            WorkshopDeletionCommand {
                idempotency_key: format!("authority-delete-{workshop_id}"),
                expected_version: 2,
                recovery_id: Uuid::new_v4(),
                correlation_id: Uuid::new_v4(),
                trace_context: control_persistence::W3cTraceContext::default(),
            }
        )
        .await,
        Err(PlatformError::Forbidden)
    ));
    let substituted_confirmation = confirm_workshop_deletion(
        &mutations,
        &principal,
        workshop_id,
        DeleteWorkshopBody {
            confirmation: slug.clone(),
        },
    )
    .await
    .expect("confirm substituted request");
    assert!(matches!(
        schedule_workshop_deletion(
            &mutations,
            &admin,
            substituted_confirmation,
            WorkshopDeletionCommand {
                idempotency_key: key,
                expected_version: 2,
                recovery_id: Uuid::new_v4(),
                correlation_id: Uuid::new_v4(),
                trace_context: control_persistence::W3cTraceContext::default(),
            }
        )
        .await,
        Err(PlatformError::Conflict(
            "Idempotency-Key was already used for another request"
        ))
    ));
    let backup_admin = Uuid::new_v4();
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(backup_admin)
        .bind(format!("deletion-backup-{backup_admin}@example.test"))
        .execute(fixture.store.pool())
        .await
        .expect("insert backup deletion administrator");
    sqlx::query("insert into control.platform_role_assignments(id,user_id,role,granted_by,grant_reason_code) values($1,$2,'technical_admin',$2,'test')")
        .bind(Uuid::new_v4()).bind(backup_admin).execute(fixture.store.pool()).await
        .expect("insert backup deletion authority");
    sqlx::query("update control.platform_role_assignments set revoked_at=now(),revoked_by=$1,revoke_reason_code='test',version=version+1 where user_id=$1 and role='technical_admin' and revoked_at is null")
        .bind(principal.user_id).execute(fixture.store.pool()).await
        .expect("revoke deletion authority after minting");
    let revoked_confirmation = confirm_workshop_deletion(
        &mutations,
        &principal,
        workshop_id,
        DeleteWorkshopBody {
            confirmation: slug.clone(),
        },
    )
    .await
    .expect("confirm request with previously minted authority");
    assert!(matches!(
        schedule_workshop_deletion(
            &mutations,
            &admin,
            revoked_confirmation,
            WorkshopDeletionCommand {
                idempotency_key: format!("revoked-delete-{workshop_id}"),
                expected_version: 2,
                recovery_id: Uuid::new_v4(),
                correlation_id: Uuid::new_v4(),
                trace_context: control_persistence::W3cTraceContext::default(),
            }
        )
        .await,
        Err(PlatformError::Forbidden)
    ));
    let after_rejections: (i64, i64, i64, i64) = sqlx::query_as(
        "select (select count(*) from control.commands),
                (select count(*) from control.operations),
                (select count(*) from control.workshop_recovery_points),
                (select count(*) from control.audit_events)",
    )
    .fetch_one(fixture.store.pool())
    .await
    .expect("count state after rejection cases");
    assert_eq!(after_rejections, before_rejections);
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn release_preflight_is_atomic_replayable_and_exactly_authorized() {
    let fixture = fixture().await;
    let principal = Principal {
        user_id: Uuid::new_v4(),
        issuer: "https://identity.example.test".into(),
        subject: "release-operator".into(),
        email: "release-operator@example.test".into(),
        recent_strong_authentication: true,
    };
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(principal.user_id)
        .bind(&principal.email)
        .execute(fixture.store.pool())
        .await
        .expect("insert release operator");
    let bootstrap_admin = Uuid::new_v4();
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(bootstrap_admin)
        .bind(format!(
            "preflight-bootstrap-{bootstrap_admin}@example.test"
        ))
        .execute(fixture.store.pool())
        .await
        .expect("insert bootstrap administrator");
    sqlx::query("insert into control.platform_role_assignments(id,user_id,role,granted_by,grant_reason_code) values($1,$2,'technical_admin',$2,'test')")
        .bind(Uuid::new_v4()).bind(bootstrap_admin).execute(fixture.store.pool()).await
        .expect("insert bootstrap administrator role");
    sqlx::query("insert into control.platform_role_assignments(id,user_id,role,granted_by,grant_reason_code) values($1,$2,'release_operator',$2,'test')")
        .bind(Uuid::new_v4()).bind(principal.user_id).execute(fixture.store.pool()).await
        .expect("insert release authority");
    let suffix = Uuid::new_v4().simple().to_string();
    let release_id = format!("odoo-2026.09.06-{}", &suffix[..12]);
    let digest = |byte: char| format!("sha256:{}", byte.to_string().repeat(64));
    sqlx::query("insert into control.application_releases(id,source_commit,odoo_version,odoo_subject_digest,extension_subject_digest,odoo_runtime,extension_bundle,pair_qualifications,manifest_digest,addon_versions,compatibility,bridge_contract,schema_epoch,change_class,required_postconditions,manifest,signature_bundle_ref,extension_signature_ref,sbom_ref,published_at,publication_idempotency_key,publication_request_digest) values($1,$2,'19.0',$3,$4,'{}','{}','[{}]',$5,'{}','{}','>=3.2.0,<4.0.0',1,'A','[]',$6,'oci://signature','oci://extension-signature','oci://sbom',now(),$7,$8)")
        .bind(&release_id).bind("a".repeat(40)).bind(digest('b')).bind(digest('c'))
        .bind(digest('d')).bind(serde_json::json!({"release_id":release_id}))
        .bind(format!("publish-{release_id}")).bind(vec![9_u8; 32])
        .execute(fixture.store.pool()).await.expect("insert candidate release");
    let overview_store = PlatformOverviewStore::new(fixture.store.clone());
    let mutations = control_persistence::api_platform::PlatformMutationStore::new(
        fixture.store.clone(),
        fixture.tenant_store.clone(),
    );
    let fleet = authorize(
        &overview_store,
        &principal,
        PlatformPermission::OperateFleet,
    )
    .await
    .expect("mint release authority");
    let key = format!("preflight-{release_id}");
    let correlation_id = Uuid::new_v4();
    let trace_parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_owned();
    let trace_state = "vendor=preflight".to_owned();
    let first = preflight_release(
        &mutations,
        &fleet,
        &release_id,
        ReleasePreflightCommand {
            idempotency_key: key.clone(),
            expected_version: 1,
            correlation_id,
            trace_context: control_persistence::W3cTraceContext {
                trace_parent: Some(trace_parent.clone()),
                trace_state: Some(trace_state.clone()),
            },
        },
    )
    .await
    .expect("start release preflight");
    assert_eq!(first.status, 202);
    assert_eq!(first.version, 2);
    assert_eq!(first.body["status"], "preflighting");
    assert_eq!(first.body["version"], 2);
    let operation_id = Uuid::parse_str(
        first.body["operation_id"]
            .as_str()
            .expect("operation id response"),
    )
    .expect("valid operation id response");

    let replay = preflight_release(
        &mutations,
        &fleet,
        &release_id,
        ReleasePreflightCommand {
            idempotency_key: key.clone(),
            expected_version: 1,
            correlation_id: Uuid::new_v4(),
            trace_context: control_persistence::W3cTraceContext::default(),
        },
    )
    .await
    .expect("replay release preflight");
    assert_eq!(replay.status, first.status);
    assert_eq!(replay.version, first.version);
    assert_eq!(replay.body, first.body);

    let durable: (String, i64, i64, i64, i64, serde_json::Value) = sqlx::query_as(
        "select r.status,r.version,
                (select count(*) from control.commands where scope=$2 and command_kind='release.preflight'),
                (select count(*) from control.operations where id=$3 and kind='odoo.release.adopt'),
                (select count(*) from control.audit_events where target_id=$1 and action='release.preflight'),
                (select payload from control.operations where id=$3)
           from control.application_releases r where r.id=$1",
    )
    .bind(&release_id)
    .bind(format!("platform:release:{release_id}"))
    .bind(operation_id)
    .fetch_one(fixture.store.pool())
    .await
    .expect("read preflight durable state");
    assert_eq!(durable.0, "preflighting");
    assert_eq!(durable.1, 2);
    assert_eq!((durable.2, durable.3, durable.4), (1, 1, 1));
    assert_eq!(
        durable.5,
        serde_json::json!({"release_id":release_id,"phase":"preflight"})
    );
    let command: (
        Uuid,
        String,
        Option<Uuid>,
        Option<i32>,
        Option<serde_json::Value>,
        Option<String>,
    ) = sqlx::query_as(
        "select id,state,operation_id,response_status,response_body,result_ref
           from control.commands
          where scope=$1 and command_kind='release.preflight'",
    )
    .bind(format!("platform:release:{release_id}"))
    .fetch_one(fixture.store.pool())
    .await
    .expect("read completed preflight command");
    assert_eq!(command.1, "completed");
    assert_eq!(command.2, Some(operation_id));
    assert_eq!(command.3, Some(202));
    assert_eq!(command.4.as_ref(), Some(&first.body));
    assert_eq!(command.5, None);
    let operation: (
        String,
        Option<Uuid>,
        Uuid,
        String,
        Option<String>,
        Option<String>,
    ) = sqlx::query_as(
        "select queue,requested_by,correlation_id,idempotency_key,trace_parent,trace_state
           from control.operations where id=$1",
    )
    .bind(operation_id)
    .fetch_one(fixture.store.pool())
    .await
    .expect("read preflight operation identity");
    assert_eq!(operation.0, "release-adoption");
    assert_eq!(operation.1, Some(principal.user_id));
    assert_eq!(operation.2, correlation_id);
    assert_eq!(operation.3, format!("command:{}", command.0));
    assert_eq!(operation.4.as_deref(), Some(trace_parent.as_str()));
    assert_eq!(operation.5.as_deref(), Some(trace_state.as_str()));
    let audit: (Option<Uuid>, Uuid, serde_json::Value) = sqlx::query_as(
        "select actor_audit_subject_id,correlation_id,detail
           from control.audit_events where target_id=$1 and action='release.preflight'",
    )
    .bind(&release_id)
    .fetch_one(fixture.store.pool())
    .await
    .expect("read preflight audit identity");
    assert!(audit.0.is_some());
    assert_eq!(audit.1, correlation_id);
    assert_eq!(audit.2["command_id"], command.0.to_string());
    assert_eq!(audit.2["result_class"], "accepted");

    async fn durable_counts(store: &Store) -> (i64, i64, i64) {
        (
            sqlx::query_scalar("select count(*) from control.commands")
                .fetch_one(store.pool())
                .await
                .expect("count commands"),
            sqlx::query_scalar("select count(*) from control.operations")
                .fetch_one(store.pool())
                .await
                .expect("count operations"),
            sqlx::query_scalar("select count(*) from control.audit_events")
                .fetch_one(store.pool())
                .await
                .expect("count audits"),
        )
    }
    let accepted_counts = durable_counts(&fixture.store).await;
    assert!(matches!(
        preflight_release(
            &mutations,
            &fleet,
            "odoo-2026.09.06-fffffff",
            ReleasePreflightCommand {
                idempotency_key: "missing-release".into(),
                expected_version: 1,
                correlation_id: Uuid::new_v4(),
                trace_context: control_persistence::W3cTraceContext::default(),
            }
        )
        .await,
        Err(PlatformError::NotFound)
    ));
    assert_eq!(durable_counts(&fixture.store).await, accepted_counts);
    assert!(matches!(
        preflight_release(
            &mutations,
            &fleet,
            &release_id,
            ReleasePreflightCommand {
                idempotency_key: key,
                expected_version: 2,
                correlation_id: Uuid::new_v4(),
                trace_context: control_persistence::W3cTraceContext::default(),
            }
        )
        .await,
        Err(PlatformError::Conflict(
            "Idempotency-Key was already used for another request"
        ))
    ));
    assert_eq!(durable_counts(&fixture.store).await, accepted_counts);
    assert!(matches!(
        preflight_release(
            &mutations,
            &fleet,
            &release_id,
            ReleasePreflightCommand {
                idempotency_key: "stale-preflight".into(),
                expected_version: 1,
                correlation_id: Uuid::new_v4(),
                trace_context: control_persistence::W3cTraceContext::default(),
            }
        )
        .await,
        Err(PlatformError::PreconditionFailed("If-Match is stale"))
    ));
    assert_eq!(durable_counts(&fixture.store).await, accepted_counts);
    assert!(matches!(
        preflight_release(
            &mutations,
            &fleet,
            &release_id,
            ReleasePreflightCommand {
                idempotency_key: "wrong-state-preflight".into(),
                expected_version: 2,
                correlation_id: Uuid::new_v4(),
                trace_context: control_persistence::W3cTraceContext::default(),
            }
        )
        .await,
        Err(PlatformError::Conflict(
            "only a candidate release can be preflighted"
        ))
    ));
    assert_eq!(durable_counts(&fixture.store).await, accepted_counts);
    let view = authorize(
        &overview_store,
        &principal,
        PlatformPermission::ViewPlatform,
    )
    .await
    .expect("mint view authority");
    assert!(matches!(
        preflight_release(
            &mutations,
            &view,
            &release_id,
            ReleasePreflightCommand {
                idempotency_key: "substituted-authority".into(),
                expected_version: 2,
                correlation_id: Uuid::new_v4(),
                trace_context: control_persistence::W3cTraceContext::default(),
            }
        )
        .await,
        Err(PlatformError::Forbidden)
    ));
    assert_eq!(durable_counts(&fixture.store).await, accepted_counts);

    let backup_admin = Uuid::new_v4();
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(backup_admin)
        .bind(format!("preflight-backup-{backup_admin}@example.test"))
        .execute(fixture.store.pool())
        .await
        .expect("insert backup administrator");
    sqlx::query("insert into control.platform_role_assignments(id,user_id,role,granted_by,grant_reason_code) values($1,$2,'technical_admin',$2,'test')")
        .bind(Uuid::new_v4()).bind(backup_admin).execute(fixture.store.pool()).await
        .expect("insert backup administrator role");
    sqlx::query("update control.platform_role_assignments set revoked_at=now(),revoked_by=$1,revoke_reason_code='test',version=version+1 where user_id=$1 and role='release_operator' and revoked_at is null")
        .bind(principal.user_id).execute(fixture.store.pool()).await
        .expect("revoke release authority after minting");
    assert!(matches!(
        preflight_release(
            &mutations,
            &fleet,
            &release_id,
            ReleasePreflightCommand {
                idempotency_key: "revoked-preflight".into(),
                expected_version: 2,
                correlation_id: Uuid::new_v4(),
                trace_context: control_persistence::W3cTraceContext::default(),
            }
        )
        .await,
        Err(PlatformError::Forbidden)
    ));
    assert_eq!(durable_counts(&fixture.store).await, accepted_counts);
    let before = overview_store.release(&release_id).await.unwrap().unwrap();
    assert_eq!(before.affected_workshops, 0);
    assert_eq!(before.fleet_state, None);
    assert_eq!(before.readiness_state.as_deref(), Some("pending"));
    sqlx::query("update control.operations set state='dead_letter',failure_class='provider_unavailable' where id=$1")
        .bind(operation_id).execute(fixture.store.pool()).await.unwrap();
    let detail = overview_store.release(&release_id).await.unwrap().unwrap();
    assert_eq!(detail.readiness_state.as_deref(), Some("dead_letter"));
    sqlx::query("insert into control.release_fleet_runs(id,release_id,operation_id,fleet_generation,state,tenant_snapshot) values($1,$2,$3,1,'preparing','[{\"workshop_id\":\"first\"},{\"workshop_id\":\"second\"}]')")
        .bind(Uuid::new_v4()).bind(&release_id).bind(operation_id)
        .execute(fixture.store.pool()).await.unwrap();
    let detail = overview_store.release(&release_id).await.unwrap().unwrap();
    assert_eq!(
        detail.affected_workshops, 2,
        "deployment uses its frozen scope"
    );
    assert_eq!(detail.fleet_state.as_deref(), Some("preparing"));
    let listing = overview_store.releases().await.unwrap();
    let listed = listing.iter().find(|row| row.id == release_id).unwrap();
    assert_eq!(listed.affected_workshops, detail.affected_workshops);
    assert_eq!(listed.fleet_state, detail.fleet_state);
    assert_eq!(detail.fleet_operation_state.as_deref(), Some("dead_letter"));
    assert_eq!(listed.fleet_operation_state, detail.fleet_operation_state);
    sqlx::query("update control.operations set state='awaiting_reconciliation' where id=$1")
        .bind(operation_id)
        .execute(fixture.store.pool())
        .await
        .unwrap();
    let reconciling = overview_store.release(&release_id).await.unwrap().unwrap();
    assert_eq!(reconciling.fleet_state.as_deref(), Some("preparing"));
    assert_eq!(
        reconciling.fleet_operation_state.as_deref(),
        Some("awaiting_reconciliation")
    );
    assert_eq!(listed.readiness_state, detail.readiness_state);
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn release_adoption_is_atomic_replayable_and_exactly_authorized() {
    let fixture = fixture().await;
    let principal = Principal {
        user_id: Uuid::new_v4(),
        issuer: "https://identity.example.test".into(),
        subject: "adoption-operator".into(),
        email: "adoption-operator@example.test".into(),
        recent_strong_authentication: true,
    };
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(principal.user_id)
        .bind(&principal.email)
        .execute(fixture.store.pool())
        .await
        .expect("insert adoption operator");
    sqlx::query("insert into control.platform_role_assignments(id,user_id,role,granted_by,grant_reason_code) values($1,$2,'technical_admin',$2,'test')")
        .bind(Uuid::new_v4()).bind(principal.user_id).execute(fixture.store.pool()).await
        .expect("insert adoption authority");
    sqlx::query("insert into control.capability_registry_versions(version,source_digest,active) values(1,$1,true)")
        .bind(format!("sha256:{}", "1".repeat(64)))
        .execute(fixture.store.pool()).await.expect("insert adoption registry version");
    let release_id = format!(
        "odoo-2026.09.06-{}",
        &Uuid::new_v4().simple().to_string()[..12]
    );
    let digest = |byte: char| format!("sha256:{}", byte.to_string().repeat(64));
    sqlx::query("insert into control.application_releases(id,source_commit,odoo_version,odoo_subject_digest,extension_subject_digest,odoo_runtime,extension_bundle,pair_qualifications,manifest_digest,addon_versions,compatibility,bridge_contract,schema_epoch,change_class,required_postconditions,manifest,signature_bundle_ref,extension_signature_ref,sbom_ref,published_at,status,publication_idempotency_key,publication_request_digest) values($1,$2,'19.0',$3,$4,'{}','{}','[{}]',$5,'{}','{}','>=3.2.0,<4.0.0',1,'A','[]',$6,'oci://signature','oci://extension-signature','oci://sbom',now(),'prepared',$7,$8)")
        .bind(&release_id).bind("a".repeat(40)).bind(digest('b')).bind(digest('c'))
        .bind(digest('d')).bind(serde_json::json!({"release_id":release_id,"capability_registry_version":1}))
        .bind(format!("publish-{release_id}")).bind(vec![8_u8; 32])
        .execute(fixture.store.pool()).await.expect("insert prepared release");
    let workshop_id = Uuid::new_v4();
    let database_id = Uuid::new_v4();
    sqlx::query("insert into control.workshops(id,slug,display_name,time_zone,status) values($1,$2,'Adoption target','Europe/Paris','active')")
        .bind(workshop_id).bind(format!("adopt-{}", workshop_id.simple()))
        .execute(fixture.store.pool()).await.expect("insert adoption workshop");
    sqlx::query("insert into control.odoo_databases(id,workshop_id,kind,database_ref,public_hostname,label,state,routable) values($1,$2,'primary',$3,$4,'Primary','ready',true)")
        .bind(database_id).bind(workshop_id).bind(format!("mb_{}", database_id.simple()))
        .bind(format!("{database_id}.example.test")).execute(fixture.store.pool()).await
        .expect("insert adoption database");
    let overview_store = PlatformOverviewStore::new(fixture.store.clone());
    let mutations = control_persistence::api_platform::PlatformMutationStore::new(
        fixture.store.clone(),
        fixture.tenant_store.clone(),
    );
    let fleet = authorize(
        &overview_store,
        &principal,
        PlatformPermission::OperateFleet,
    )
    .await
    .expect("mint fleet authority");
    sqlx::query("insert into control.operations(id,kind,queue,payload,correlation_id,idempotency_key,state,checkpoint) values($1,'odoo.release.adopt','release-adoption',$2,$1,$3,'succeeded',jsonb_build_object('readiness_inputs',control.release_readiness_inputs()))")
        .bind(Uuid::new_v4()).bind(serde_json::json!({"release_id":release_id,"phase":"preflight"}))
        .bind(format!("checked-{release_id}")).execute(fixture.store.pool()).await
        .expect("record verified readiness inputs");
    let key = format!("adopt-{release_id}");
    let operation_id = Uuid::new_v4();
    let fleet_run_id = Uuid::new_v4();
    let confirmed = confirm_release_adoption(
        &principal,
        release_id.clone(),
        AdoptReleaseBody {
            confirmation: release_id.clone(),
        },
    )
    .expect("confirm release adoption");
    let first = adopt_release(
        &mutations,
        &fleet,
        confirmed,
        ReleaseAdoptionCommand {
            idempotency_key: key.clone(),
            expected_version: 1,
            operation_id,
            fleet_run_id,
            correlation_id: Uuid::new_v4(),
            trace_context: control_persistence::W3cTraceContext::default(),
        },
    )
    .await
    .expect("adopt prepared release");
    assert_eq!(first.status, 202);
    assert_eq!(first.version, 1);
    assert_eq!(first.body["operation_id"], operation_id.to_string());
    assert_eq!(first.body["fleet_run_id"], fleet_run_id.to_string());
    assert_eq!(first.body["tenant_count"], 1);

    let replay_confirmation = confirm_release_adoption(
        &principal,
        release_id.clone(),
        AdoptReleaseBody {
            confirmation: release_id.clone(),
        },
    )
    .expect("confirm replay");
    let replay = adopt_release(
        &mutations,
        &fleet,
        replay_confirmation,
        ReleaseAdoptionCommand {
            idempotency_key: key.clone(),
            expected_version: 1,
            operation_id: Uuid::new_v4(),
            fleet_run_id: Uuid::new_v4(),
            correlation_id: Uuid::new_v4(),
            trace_context: control_persistence::W3cTraceContext::default(),
        },
    )
    .await
    .expect("replay adoption");
    assert_eq!(replay.body, first.body);
    let durable: (i64, i64, i64, i64, i64, Option<String>) = sqlx::query_as(
        "select (select count(*) from control.commands where command_kind='release.adopt'),
                (select count(*) from control.operations where id=$1),
                (select count(*) from control.release_fleet_runs where id=$2),
                (select count(*) from control.tenant_release_adoptions where release_id=$3),
                (select count(*) from control.audit_events where target_id=$3 and action='release.adopt'),
                (select result_ref from control.commands where command_kind='release.adopt')",
    )
    .bind(operation_id).bind(fleet_run_id).bind(&release_id)
    .fetch_one(fixture.store.pool()).await.expect("read adoption state");
    assert_eq!(durable, (1, 1, 1, 1, 1, None));
    assert_eq!(
        sqlx::query_scalar::<_, serde_json::Value>(
            "select tenant_snapshot from control.release_fleet_runs where id=$1"
        )
        .bind(fleet_run_id)
        .fetch_one(fixture.store.pool())
        .await
        .expect("read fleet snapshot"),
        serde_json::json!([{"workshop_id":workshop_id,"database_id":database_id,"database_ref":format!("mb_{}", database_id.simple()),"paperless_enabled":false}])
    );

    let before: (i64, i64, i64, i64) = (durable.0, durable.1 + 1, durable.2, durable.4);
    let stale_confirmation = confirm_release_adoption(
        &principal,
        release_id.clone(),
        AdoptReleaseBody {
            confirmation: release_id.clone(),
        },
    )
    .expect("confirm stale request");
    assert!(matches!(
        adopt_release(
            &mutations,
            &fleet,
            stale_confirmation,
            ReleaseAdoptionCommand {
                idempotency_key: "stale-adoption".into(),
                expected_version: 2,
                operation_id: Uuid::new_v4(),
                fleet_run_id: Uuid::new_v4(),
                correlation_id: Uuid::new_v4(),
                trace_context: control_persistence::W3cTraceContext::default(),
            },
        )
        .await,
        Err(PlatformError::PreconditionFailed("If-Match is stale"))
    ));
    let after: (i64, i64, i64, i64) = sqlx::query_as(
        "select (select count(*) from control.commands where command_kind='release.adopt'),
                (select count(*) from control.operations where kind='odoo.release.adopt'),
                (select count(*) from control.release_fleet_runs),
                (select count(*) from control.audit_events where action='release.adopt')",
    )
    .fetch_one(fixture.store.pool())
    .await
    .expect("count state after stale rejection");
    assert_eq!(after, before);
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn release_retry_is_closed_exactly_authorized_and_read_only() {
    let fixture = fixture().await;
    let principal = Principal {
        user_id: Uuid::new_v4(),
        issuer: "https://identity.example.test".into(),
        subject: "retry-operator".into(),
        email: "retry-operator@example.test".into(),
        recent_strong_authentication: true,
    };
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(principal.user_id)
        .bind(&principal.email)
        .execute(fixture.store.pool())
        .await
        .expect("insert retry operator");
    sqlx::query("insert into control.platform_role_assignments(id,user_id,role,granted_by,grant_reason_code) values($1,$2,'technical_admin',$2,'test')")
        .bind(Uuid::new_v4()).bind(principal.user_id).execute(fixture.store.pool()).await
        .expect("insert retry authority");
    let overview_store = PlatformOverviewStore::new(fixture.store.clone());
    let mutations = control_persistence::api_platform::PlatformMutationStore::new(
        fixture.store.clone(),
        fixture.tenant_store.clone(),
    );
    let fleet = authorize(
        &overview_store,
        &principal,
        PlatformPermission::OperateFleet,
    )
    .await
    .expect("mint retry authority");
    async fn durable_retry_counts(store: &Store) -> (i64, i64, i64, i64) {
        sqlx::query_as::<_, (i64, i64, i64, i64)>(
            "select (select count(*) from control.application_releases),
                    (select count(*) from control.tenant_release_adoptions),
                    (select count(*) from control.commands),
                    (select count(*) from control.operations)",
        )
        .fetch_one(store.pool())
        .await
        .expect("count retry durable state")
    }
    let empty_counts = durable_retry_counts(&fixture.store).await;
    assert!(matches!(
        retry_failed_release(&mutations, &fleet, "odoo-2026.09.06-fffffff").await,
        Err(PlatformError::Conflict(
            "release has no failed tenant adoptions"
        ))
    ));
    assert_eq!(durable_retry_counts(&fixture.store).await, empty_counts);

    let suffix = Uuid::new_v4().simple().to_string();
    let release_id = format!("odoo-2026.09.06-{}", &suffix[..12]);
    let digest = |byte: char| format!("sha256:{}", byte.to_string().repeat(64));
    sqlx::query("insert into control.application_releases(id,source_commit,odoo_version,odoo_subject_digest,extension_subject_digest,odoo_runtime,extension_bundle,pair_qualifications,manifest_digest,addon_versions,compatibility,bridge_contract,schema_epoch,change_class,required_postconditions,manifest,signature_bundle_ref,extension_signature_ref,sbom_ref,published_at,publication_idempotency_key,publication_request_digest) values($1,$2,'19.0',$3,$4,'{}','{}','[{}]',$5,'{}','{}','>=3.2.0,<4.0.0',1,'A','[]',$6,'oci://signature','oci://extension-signature','oci://sbom',now(),$7,$8)")
        .bind(&release_id).bind("a".repeat(40)).bind(digest('b')).bind(digest('c'))
        .bind(digest('d')).bind(serde_json::json!({"release_id":release_id}))
        .bind(format!("retry-publish-{release_id}")).bind(vec![8_u8; 32])
        .execute(fixture.store.pool()).await.expect("insert retry release");
    let workshop_id = Uuid::new_v4();
    let database_id = Uuid::new_v4();
    sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,'Retry tenant','Europe/Paris')")
        .bind(workshop_id).bind(format!("retry-{}", workshop_id.simple()))
        .execute(fixture.store.pool()).await.expect("insert retry workshop");
    sqlx::query("insert into control.odoo_databases(id,workshop_id,kind,database_ref,public_hostname,label,state,routable) values($1,$2,'primary',$3,$4,'Primary','ready',true)")
        .bind(database_id).bind(workshop_id).bind(format!("mb_{}", database_id.simple()))
        .bind(format!("{database_id}.example.test")).execute(fixture.store.pool()).await
        .expect("insert retry database");
    sqlx::query(
        "insert into control.capability_registry_versions(version,source_digest) values(1,$1)",
    )
    .bind(digest('e'))
    .execute(fixture.store.pool())
    .await
    .expect("insert retry registry version");
    sqlx::query("insert into control.tenant_release_adoptions(id,workshop_id,database_id,release_id,registry_version,state,target_schema_epoch,failure_class) values($1,$2,$3,$4,1,'failed',1,'test_failure')")
        .bind(Uuid::new_v4()).bind(workshop_id).bind(database_id).bind(&release_id)
        .execute(fixture.store.pool()).await.expect("insert failed tenant adoption");
    let failed_counts = durable_retry_counts(&fixture.store).await;
    assert!(matches!(
        retry_failed_release(&mutations, &fleet, &release_id).await,
        Err(PlatformError::Conflict(
            "failed tenants must be restored or explicitly forward-repaired before retry"
        ))
    ));
    assert_eq!(durable_retry_counts(&fixture.store).await, failed_counts);

    let view = authorize(
        &overview_store,
        &principal,
        PlatformPermission::ViewPlatform,
    )
    .await
    .expect("mint retry view authority");
    assert!(matches!(
        retry_failed_release(&mutations, &view, &release_id).await,
        Err(PlatformError::Forbidden)
    ));
    assert_eq!(durable_retry_counts(&fixture.store).await, failed_counts);

    let backup_admin = Uuid::new_v4();
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(backup_admin)
        .bind(format!("retry-backup-{backup_admin}@example.test"))
        .execute(fixture.store.pool())
        .await
        .expect("insert backup retry administrator");
    sqlx::query("insert into control.platform_role_assignments(id,user_id,role,granted_by,grant_reason_code) values($1,$2,'technical_admin',$2,'test')")
        .bind(Uuid::new_v4()).bind(backup_admin).execute(fixture.store.pool()).await
        .expect("insert backup retry authority");
    sqlx::query("update control.platform_role_assignments set revoked_at=now(),revoked_by=$1,revoke_reason_code='test',version=version+1 where user_id=$1 and role='technical_admin' and revoked_at is null")
        .bind(principal.user_id).execute(fixture.store.pool()).await
        .expect("revoke retry authority after minting");
    assert!(matches!(
        retry_failed_release(&mutations, &fleet, &release_id).await,
        Err(PlatformError::Forbidden)
    ));
    assert_eq!(durable_retry_counts(&fixture.store).await, failed_counts);
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn release_adoption_refreshes_stale_readiness_before_starting_a_fleet() {
    let fixture = fixture().await;
    let principal = Principal {
        user_id: Uuid::new_v4(),
        issuer: "https://identity.example.test".into(),
        subject: "adoption-operator".into(),
        email: "adoption-operator@example.test".into(),
        recent_strong_authentication: true,
    };
    sqlx::query("insert into control.users(id,email) values($1,$2)")
        .bind(principal.user_id)
        .bind(&principal.email)
        .execute(fixture.store.pool())
        .await
        .expect("insert adoption operator");
    sqlx::query("insert into control.platform_role_assignments(id,user_id,role,granted_by,grant_reason_code) values($1,$2,'technical_admin',$2,'test')")
        .bind(Uuid::new_v4()).bind(principal.user_id).execute(fixture.store.pool()).await
        .expect("insert adoption authority");
    sqlx::query("insert into control.capability_registry_versions(version,source_digest,active) values(1,$1,true)")
        .bind(format!("sha256:{}", "1".repeat(64)))
        .execute(fixture.store.pool()).await.expect("insert adoption registry version");
    let release_id = format!(
        "odoo-2026.09.06-{}",
        &Uuid::new_v4().simple().to_string()[..12]
    );
    let digest = |byte: char| format!("sha256:{}", byte.to_string().repeat(64));
    sqlx::query("insert into control.application_releases(id,source_commit,odoo_version,odoo_subject_digest,extension_subject_digest,odoo_runtime,extension_bundle,pair_qualifications,manifest_digest,addon_versions,compatibility,bridge_contract,schema_epoch,change_class,required_postconditions,manifest,signature_bundle_ref,extension_signature_ref,sbom_ref,published_at,status,publication_idempotency_key,publication_request_digest) values($1,$2,'19.0',$3,$4,'{}','{}','[{}]',$5,'{}','{}','>=3.2.0,<4.0.0',1,'A','[]',$6,'oci://signature','oci://extension-signature','oci://sbom',now(),'prepared',$7,$8)")
        .bind(&release_id).bind("a".repeat(40)).bind(digest('b')).bind(digest('c'))
        .bind(digest('d')).bind(serde_json::json!({"release_id":release_id,"capability_registry_version":1}))
        .bind(format!("publish-{release_id}")).bind(vec![8_u8; 32])
        .execute(fixture.store.pool()).await.expect("insert prepared release");
    let workshop_id = Uuid::new_v4();
    let database_id = Uuid::new_v4();
    sqlx::query("insert into control.workshops(id,slug,display_name,time_zone,status) values($1,$2,'Adoption target','Europe/Paris','active')")
        .bind(workshop_id).bind(format!("adopt-{}", workshop_id.simple()))
        .execute(fixture.store.pool()).await.expect("insert adoption workshop");
    sqlx::query("insert into control.odoo_databases(id,workshop_id,kind,database_ref,public_hostname,label,state,routable) values($1,$2,'primary',$3,$4,'Primary','ready',true)")
        .bind(database_id).bind(workshop_id).bind(format!("mb_{}", database_id.simple()))
        .bind(format!("{database_id}.example.test")).execute(fixture.store.pool()).await
        .expect("insert adoption database");
    let overview_store = PlatformOverviewStore::new(fixture.store.clone());
    let mutations = control_persistence::api_platform::PlatformMutationStore::new(
        fixture.store.clone(),
        fixture.tenant_store.clone(),
    );
    let fleet = authorize(
        &overview_store,
        &principal,
        PlatformPermission::OperateFleet,
    )
    .await
    .expect("mint fleet authority");
    sqlx::query("insert into control.operations(id,kind,queue,payload,correlation_id,idempotency_key,state,checkpoint) values($1,'odoo.release.adopt','release-adoption',$2,$1,$3,'succeeded',jsonb_build_object('readiness_inputs',control.release_readiness_inputs()))")
        .bind(Uuid::new_v4()).bind(serde_json::json!({"release_id":release_id,"phase":"preflight"}))
        .bind(format!("checked-{release_id}")).execute(fixture.store.pool()).await
        .expect("record verified readiness inputs");
    // A registry change invalidates the exact inputs checked above.
    sqlx::query("update control.capability_registry_versions set source_digest=$1 where version=1")
        .bind(format!("sha256:{}", "2".repeat(64)))
        .execute(fixture.store.pool())
        .await
        .expect("change readiness inputs");
    let confirm = || {
        confirm_release_adoption(
            &principal,
            release_id.clone(),
            AdoptReleaseBody {
                confirmation: release_id.clone(),
            },
        )
        .expect("confirm deployment")
    };
    let command = || ReleaseAdoptionCommand {
        idempotency_key: format!("refresh-{release_id}"),
        expected_version: 1,
        operation_id: Uuid::new_v4(),
        fleet_run_id: Uuid::new_v4(),
        correlation_id: Uuid::new_v4(),
        trace_context: control_persistence::W3cTraceContext::default(),
    };
    let refreshed = adopt_release(&mutations, &fleet, confirm(), command())
        .await
        .expect("refresh stale readiness");
    assert_eq!(refreshed.status, 202);
    assert_eq!(refreshed.version, 2);
    assert_eq!(refreshed.body["status"], "preflighting");
    assert_eq!(refreshed.body["tenant_count"], 1);
    assert!(refreshed.body.get("fleet_run_id").is_none());
    let replay = adopt_release(&mutations, &fleet, confirm(), command())
        .await
        .expect("replay readiness refresh");
    assert_eq!(replay.version, refreshed.version);
    assert_eq!(replay.body, refreshed.body);
    let counts: (i64,i64,i64) = sqlx::query_as("select (select count(*) from control.release_fleet_runs),(select count(*) from control.tenant_release_adoptions),(select count(*) from control.operations where state='pending' and payload->>'phase'='preflight')")
        .fetch_one(fixture.store.pool()).await.expect("read nondeployment counts");
    assert_eq!(counts, (0, 0, 1));
    let op_id: Uuid =
        serde_json::from_value(refreshed.body["operation_id"].clone()).expect("refresh id");
    // Simulate successful worker completion; the next decision uses its new version.
    sqlx::query("update control.operations set state='succeeded',checkpoint=jsonb_build_object('readiness_inputs',control.release_readiness_inputs()) where id=$1")
        .bind(op_id).execute(fixture.store.pool()).await.expect("complete new readiness");
    for state in ["canary", "prepared"] {
        sqlx::query(
            "update control.application_releases set status=$2,version=version+1 where id=$1",
        )
        .bind(&release_id)
        .bind(state)
        .execute(fixture.store.pool())
        .await
        .expect("advance checked release");
    }
    let deployed = adopt_release(
        &mutations,
        &fleet,
        confirm(),
        ReleaseAdoptionCommand {
            idempotency_key: format!("deploy-refreshed-{release_id}"),
            expected_version: 4,
            operation_id: Uuid::new_v4(),
            fleet_run_id: Uuid::new_v4(),
            correlation_id: Uuid::new_v4(),
            trace_context: control_persistence::W3cTraceContext::default(),
        },
    )
    .await
    .expect("deploy with fresh confirmation");
    assert!(deployed.body.get("fleet_run_id").is_some());
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn local_build_admission_is_durable_idempotent_and_workspace_scoped() {
    let fixture = fixture().await;
    let mutations = control_persistence::api_platform::PlatformMutationStore::new(
        fixture.store.clone(),
        fixture.tenant_store.clone(),
    );
    let id = Uuid::new_v4();
    let actor = Uuid::new_v4();
    mutations
        .enqueue_local_release_build(id, "local-command", "dev1", actor)
        .await
        .unwrap();
    mutations
        .enqueue_local_release_build(id, "local-command", "dev1", actor)
        .await
        .unwrap();
    // Reusing either identity cannot create a second job or move it to another workspace.
    mutations
        .enqueue_local_release_build(Uuid::new_v4(), "local-command", "dev2", actor)
        .await
        .unwrap();
    mutations
        .enqueue_local_release_build(id, "other-command", "dev1", actor)
        .await
        .unwrap();
    let builds = mutations.local_release_builds("dev1").await.unwrap();
    assert_eq!(builds.len(), 1);
    assert_eq!(builds[0]["id"], id.to_string());
    assert_eq!(builds[0]["source"], "local");
    assert_eq!(builds[0]["status"], "queued");
    assert!(builds[0].get("idempotency_key").is_none());
    assert!(builds[0].get("actor_id").is_none());
    assert!(
        mutations
            .local_release_builds("dev2")
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        mutations
            .local_release_build("other-command", "dev1")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        mutations
            .local_release_build("local-command", "dev2")
            .await
            .unwrap()
            .is_none()
    );
    sqlx::query("update control.local_release_builds set status='building' where id=$1")
        .bind(id)
        .execute(fixture.store.pool())
        .await
        .unwrap();
    mutations
        .enqueue_local_release_build(id, "local-command", "dev1", actor)
        .await
        .unwrap();
    assert_eq!(
        mutations
            .local_release_build("local-command", "dev1")
            .await
            .unwrap()
            .unwrap()["status"],
        "building"
    );
    assert!(
        sqlx::query("update control.local_release_builds set status='ready' where id=$1")
            .bind(id)
            .execute(fixture.store.pool())
            .await
            .is_err()
    );
    let inputs: serde_json::Value =
        sqlx::query_scalar("select control.local_release_build_inputs()")
            .fetch_one(fixture.store.pool())
            .await
            .unwrap();
    assert_eq!(inputs["schema_epoch"], 1);
    assert_eq!(inputs["upgradeable_from"], serde_json::json!([]));
    assert!(inputs.get("tenants").is_none());
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CONTROL_TEST_ADMIN_URL and creates a disposable database"]
async fn local_build_database_roles_separate_admission_from_runner_progress() {
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(&std::env::var("CONTROL_TEST_ADMIN_URL").unwrap())
        .await
        .unwrap();
    sqlx::query("do $$ begin if not exists(select 1 from pg_roles where rolname='control_local_builder') then create role control_local_builder nologin; end if; end $$")
        .execute(&admin).await.unwrap();
    admin.close().await;
    let fixture = fixture().await;
    let id = Uuid::new_v4();
    let mut api = fixture.store.pool().begin().await.unwrap();
    sqlx::query("set local role control_api")
        .execute(&mut *api)
        .await
        .unwrap();
    sqlx::query("insert into control.local_release_builds(id,idempotency_key,workspace,actor_id) values($1,'role-test','dev1',$2)")
        .bind(id).bind(Uuid::new_v4()).execute(&mut *api).await.unwrap();
    api.commit().await.unwrap();
    let mut api = fixture.store.pool().begin().await.unwrap();
    sqlx::query("set local role control_api")
        .execute(&mut *api)
        .await
        .unwrap();
    assert!(
        sqlx::query("update control.local_release_builds set status='building' where id=$1")
            .bind(id)
            .execute(&mut *api)
            .await
            .is_err()
    );
    api.rollback().await.unwrap();
    let mut runner = fixture.store.pool().begin().await.unwrap();
    sqlx::query("set local role control_local_builder")
        .execute(&mut *runner)
        .await
        .unwrap();
    sqlx::query("update control.local_release_builds set status='snapshotting',updated_at=now() where id=$1").bind(id).execute(&mut *runner).await.unwrap();
    let inputs: serde_json::Value =
        sqlx::query_scalar("select control.local_release_build_inputs()")
            .fetch_one(&mut *runner)
            .await
            .unwrap();
    assert!(inputs.get("capability_registry_version").is_some());
    runner.commit().await.unwrap();
    let mut runner = fixture.store.pool().begin().await.unwrap();
    sqlx::query("set local role control_local_builder")
        .execute(&mut *runner)
        .await
        .unwrap();
    assert!(
        sqlx::query("select * from control.users")
            .execute(&mut *runner)
            .await
            .is_err()
    );
    runner.rollback().await.unwrap();
    fixture.cleanup().await;
}
