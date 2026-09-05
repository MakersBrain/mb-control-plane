use super::*;

use crate::api::state::DomainsState;
use crate::auth::WorkshopScope;
use crate::outbound_http::TraceRequestBuilderExt as _;
use axum::extract::Extension;
use control_persistence::api_domains::{ClaimDomain, ClaimDomainOutcome};
use rand::distr::{Alphanumeric, SampleString};
use std::future::Future;
use url::Url;

pub(crate) use control_api::domains::{
    CustomDomainCreateBody, WebshopDomainResponse, normalize_custom_hostname,
};

fn txt_answer_matches(payload: &Value, expected: &str) -> bool {
    payload
        .get("Answer")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|answer| answer.get("type").and_then(Value::as_u64) == Some(16))
        .filter_map(|answer| answer.get("data").and_then(Value::as_str))
        .any(|data| {
            data.chars()
                .filter(|character| *character != '"' && !character.is_ascii_whitespace())
                .collect::<String>()
                == expected
        })
}

async fn ownership_txt_present(
    client: &reqwest::Client,
    name: &str,
    expected: &str,
) -> ApiResult<bool> {
    let mut endpoint = Url::parse("https://cloudflare-dns.com/dns-query")
        .map_err(|error| ApiError::Internal(error.into()))?;
    endpoint
        .query_pairs_mut()
        .append_pair("name", name)
        .append_pair("type", "TXT");
    let response = client
        .get(endpoint)
        .header(header::ACCEPT, "application/dns-json")
        .with_current_trace_context()
        .send()
        .await
        .map_err(|_| ApiError::Conflict("DNS verification is temporarily unavailable"))?;
    if !response.status().is_success() {
        return Err(ApiError::Conflict(
            "DNS verification is temporarily unavailable",
        ));
    }
    let payload = response
        .json::<Value>()
        .await
        .map_err(|_| ApiError::Conflict("DNS verification returned an invalid response"))?;
    Ok(txt_answer_matches(&payload, expected))
}

async fn observe_after_preflight<Preflight, Observation, Observe>(
    preflight: Preflight,
    observe: Observe,
) -> ApiResult<(
    control_persistence::api_domains::DomainOwnershipChallenge,
    bool,
)>
where
    Preflight:
        Future<Output = ApiResult<control_persistence::api_domains::DomainOwnershipChallenge>>,
    Observe: FnOnce(String, String) -> Observation,
    Observation: Future<Output = ApiResult<bool>>,
{
    let challenge = preflight.await?;
    let present = observe(
        challenge.verification_name.clone(),
        challenge.verification_value.clone(),
    )
    .await?;
    Ok((challenge, present))
}

pub(super) async fn list(
    State(state): State<DomainsState>,
    Extension(scope): Extension<WorkshopScope>,
) -> ApiResult<Json<Vec<WebshopDomainResponse>>> {
    let workshop = scope.workshop_id;
    let mut transaction = state.tenant_store().begin_repeatable_read(workshop).await?;
    let listing = crate::persistence::api_domains::list(&mut transaction, workshop).await?;
    transaction.commit().await?;
    control_api::domains::render_domain_list(listing, scope.role.can_manage_modules())
        .map(Json)
        .map_err(|error| ApiError::Internal(error.into()))
}

pub(super) async fn create(
    State(state): State<DomainsState>,
    Extension(scope): Extension<WorkshopScope>,
    headers: HeaderMap,
    Json(body): Json<CustomDomainCreateBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let workshop = scope.workshop_id;
    let hostname = normalize_custom_hostname(&body.hostname, state.tenant_domain())
        .map_err(ApiError::Validation)?;
    let client_key = idempotency(&headers)?;
    let semantic = json!({"hostname":hostname});
    let command_scope = format!("workshop:{workshop}:webshop-domains");
    let mut tx = state.tenant_store().begin(scope.workshop_id).await?;
    revalidate_workshop_scope(&mut tx, &scope).await?;
    let command_id = match tx
        .admit_command(NewCommand {
            actor_user_id: scope.principal_id,
            scope: &command_scope,
            command_kind: "webshop-domain.create",
            idempotency_key: client_key,
            semantic_request: &semantic,
            expected_version: None,
        })
        .await
        .map_err(command_error)?
    {
        CommandAdmission::New { command_id } => command_id,
        CommandAdmission::Replay {
            response_status,
            response_body,
            ..
        } => {
            tx.commit().await?;
            return Ok((
                StatusCode::from_u16(response_status).unwrap_or(StatusCode::OK),
                Json(response_body.unwrap_or_else(|| json!({"replayed":true}))),
            ));
        }
        CommandAdmission::InProgress { command_id, .. } => {
            tx.commit().await?;
            return Ok((
                StatusCode::ACCEPTED,
                Json(json!({"command_id":command_id,"in_progress":true})),
            ));
        }
    };
    if !crate::persistence::api_domains::webshop_enabled(&mut tx, workshop).await? {
        return Err(ApiError::Conflict("The webshop must be enabled first"));
    }
    let proposed_id = Uuid::new_v4();
    let token = Alphanumeric.sample_string(&mut rand::rng(), 32);
    let verification_name = format!("_mb-challenge.{hostname}");
    let verification_value = format!("mb-verification={token}");
    let routing_target = format!("shops.{}", state.tenant_domain());
    let (id, version) = match crate::persistence::api_domains::claim(
        &mut tx,
        ClaimDomain {
            proposed_id,
            workshop_id: workshop,
            hostname: &hostname,
            verification_name: &verification_name,
            verification_value: &verification_value,
            routing_target: &routing_target,
            created_by: scope.principal_id,
        },
    )
    .await?
    {
        ClaimDomainOutcome::Claimed { id, version } => (id, version),
        ClaimDomainOutcome::Conflict => {
            return Err(ApiError::Conflict("This hostname is already claimed"));
        }
        ClaimDomainOutcome::ContractDrift => {
            return Err(ApiError::Internal(anyhow::anyhow!(
                "webshop domain claim contract drift"
            )));
        }
    };
    let public = json!({
        "id":id,"hostname":hostname,"kind":"custom_domain",
        "state":"ownership_pending","desired_state":"active",
        "dns_state":"pending","certificate_state":"pending",
        "verification_name":verification_name,"verification_value":verification_value,
        "routing_name":hostname,"routing_target":routing_target,
        "canonical":false,"edge_verification_records":[],"operation_id":null,
        "version":version,"can_manage":true
    });
    audit_command(
        &mut tx,
        (Some(scope.principal_id), Some(workshop)),
        "webshop-domain.create",
        "webshop-domain",
        id.to_string(),
        Uuid::new_v4(),
        command_id,
    )
    .await?;
    tx.complete_command(
        command_id,
        CommandResult {
            operation_id: None,
            response_status: StatusCode::CREATED.as_u16(),
            response_body: Some(&public),
            result_ref: None,
        },
    )
    .await
    .map_err(command_error)?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(public)))
}

pub(super) async fn verify(
    State(state): State<DomainsState>,
    Extension(scope): Extension<WorkshopScope>,
    headers: HeaderMap,
    Path((_workshop, domain_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let workshop = scope.workshop_id;
    let client_key = idempotency(&headers)?;
    let semantic = json!({"domain_id":domain_id});
    let command_scope = format!("workshop:{workshop}:webshop-domain:{domain_id}");
    let dns_client = state.dns_client().clone();
    let mut replay_lookup = state.tenant_store().begin(scope.workshop_id).await?;
    revalidate_workshop_scope(&mut replay_lookup, &scope).await?;
    let existing = control_persistence::api_commands::existing_command(
        &mut replay_lookup,
        NewCommand {
            actor_user_id: scope.principal_id,
            scope: &command_scope,
            command_kind: "webshop-domain.verify-ownership",
            idempotency_key: client_key,
            semantic_request: &semantic,
            expected_version: None,
        },
    )
    .await
    .map_err(command_error)?;
    match existing {
        Some(CommandAdmission::Replay {
            response_status,
            response_body,
            ..
        }) => {
            replay_lookup.commit().await?;
            return Ok((
                StatusCode::from_u16(response_status).unwrap_or(StatusCode::OK),
                Json(response_body.unwrap_or_else(|| json!({"replayed":true}))),
            ));
        }
        Some(CommandAdmission::InProgress { command_id, .. }) => {
            replay_lookup.commit().await?;
            return Ok((
                StatusCode::ACCEPTED,
                Json(json!({"command_id":command_id,"in_progress":true})),
            ));
        }
        Some(CommandAdmission::New { .. }) => {
            return Err(ApiError::Internal(anyhow::anyhow!(
                "read-only command lookup returned a new admission"
            )));
        }
        None => replay_lookup.commit().await?,
    }
    // Preflight and commit are deliberately separate: the external DNS read
    // must never retain membership, command, or domain locks.
    let (challenge, present) = observe_after_preflight(
        async {
            let mut preflight = state.tenant_store().begin(scope.workshop_id).await?;
            revalidate_workshop_scope(&mut preflight, &scope).await?;
            if !crate::persistence::api_domains::webshop_enabled(&mut preflight, workshop).await? {
                return Err(ApiError::Conflict("The webshop must be enabled first"));
            }
            let challenge = crate::persistence::api_domains::ownership_challenge(
                &mut preflight,
                workshop,
                domain_id,
            )
            .await?
            .ok_or(ApiError::NotFound)?;
            preflight.commit().await?;
            Ok(challenge)
        },
        |name, value| async move { ownership_txt_present(&dns_client, &name, &value).await },
    )
    .await?;

    let mut tx = state.tenant_store().begin(scope.workshop_id).await?;
    revalidate_workshop_scope(&mut tx, &scope).await?;
    let command_id = match tx
        .admit_command(NewCommand {
            actor_user_id: scope.principal_id,
            scope: &command_scope,
            command_kind: "webshop-domain.verify-ownership",
            idempotency_key: client_key,
            semantic_request: &semantic,
            expected_version: None,
        })
        .await
        .map_err(command_error)?
    {
        CommandAdmission::New { command_id } => command_id,
        CommandAdmission::Replay {
            response_status,
            response_body,
            ..
        } => {
            tx.commit().await?;
            return Ok((
                StatusCode::from_u16(response_status).unwrap_or(StatusCode::OK),
                Json(response_body.unwrap_or_else(|| json!({"replayed":true}))),
            ));
        }
        CommandAdmission::InProgress { command_id, .. } => {
            tx.commit().await?;
            return Ok((
                StatusCode::ACCEPTED,
                Json(json!({"command_id":command_id,"in_progress":true})),
            ));
        }
    };
    if !crate::persistence::api_domains::webshop_enabled(&mut tx, workshop).await? {
        return Err(ApiError::Conflict("The webshop must be enabled first"));
    }
    let mut row = crate::persistence::api_domains::record_ownership_observation(
        &mut tx, workshop, domain_id, &challenge, present,
    )
    .await?
    .ok_or(ApiError::PreconditionFailed(
        "The domain ownership challenge changed during verification",
    ))?;
    let operation_id = if present {
        let operation_id = Store::enqueue(
            &mut tx,
            NewOperation {
                kind: OperationKind::WebshopDomainReconcile,
                workshop_id: Some(workshop),
                target_user_id: None,
                desired_epoch: None,
                payload: &json!({"domain_id":domain_id}),
                requested_by: Some(scope.principal_id),
                correlation_id: Uuid::new_v4(),
                idempotency_key: &format!("command:{command_id}"),
            },
        )
        .await?;
        row = crate::persistence::api_domains::attach_operation(
            &mut tx,
            workshop,
            domain_id,
            operation_id,
        )
        .await?;
        Some(operation_id)
    } else {
        None
    };
    let public = serde_json::to_value(
        control_api::domains::render_domain(row, true)
            .map_err(|error| ApiError::Internal(error.into()))?,
    )
    .map_err(|error| ApiError::Internal(error.into()))?;
    audit_command(
        &mut tx,
        (Some(scope.principal_id), Some(workshop)),
        if present {
            "webshop-domain.ownership-verified"
        } else {
            "webshop-domain.ownership-pending"
        },
        "webshop-domain",
        domain_id.to_string(),
        Uuid::new_v4(),
        command_id,
    )
    .await?;
    tx.complete_command(
        command_id,
        CommandResult {
            operation_id,
            response_status: StatusCode::OK.as_u16(),
            response_body: Some(&public),
            result_ref: None,
        },
    )
    .await
    .map_err(command_error)?;
    tx.commit().await?;
    Ok((StatusCode::OK, Json(public)))
}

pub(super) async fn make_canonical(
    State(state): State<DomainsState>,
    Extension(scope): Extension<WorkshopScope>,
    headers: HeaderMap,
    Path((_workshop, domain_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let workshop = scope.workshop_id;
    let version = expected_version(&headers, &format!("webshop-domain-{domain_id}"))?;
    let client_key = idempotency(&headers)?;
    let semantic = json!({"domain_id":domain_id,"version":version});
    let command_scope = format!("workshop:{workshop}:webshop-domain:{domain_id}");
    let mut tx = state.tenant_store().begin(scope.workshop_id).await?;
    revalidate_workshop_scope(&mut tx, &scope).await?;
    let command_id = match tx
        .admit_command(NewCommand {
            actor_user_id: scope.principal_id,
            scope: &command_scope,
            command_kind: "webshop-domain.make-canonical",
            idempotency_key: client_key,
            semantic_request: &semantic,
            expected_version: Some(version),
        })
        .await
        .map_err(command_error)?
    {
        CommandAdmission::New { command_id } => command_id,
        CommandAdmission::Replay {
            response_status,
            response_body,
            ..
        } => {
            tx.commit().await?;
            return Ok((
                StatusCode::from_u16(response_status).unwrap_or(StatusCode::ACCEPTED),
                Json(response_body.unwrap_or_else(|| json!({"replayed":true}))),
            ));
        }
        CommandAdmission::InProgress {
            command_id,
            operation_id,
        } => {
            tx.commit().await?;
            return Ok((
                StatusCode::ACCEPTED,
                Json(json!({
                    "command_id":command_id,"operation_id":operation_id,"in_progress":true
                })),
            ));
        }
    };
    if !crate::persistence::api_domains::webshop_enabled(&mut tx, workshop).await? {
        return Err(ApiError::Conflict("The webshop must be enabled first"));
    }
    let hostname =
        crate::persistence::api_domains::active_hostname(&mut tx, workshop, domain_id, version)
            .await?
            .ok_or(ApiError::PreconditionFailed(
                "Only an active, current custom domain can become canonical",
            ))?;
    let operation_id = Store::enqueue(
        &mut tx,
        NewOperation {
            kind: OperationKind::WebshopDomainReconcile,
            workshop_id: Some(workshop),
            target_user_id: None,
            desired_epoch: None,
            payload: &json!({"domain_id":domain_id,"reason":"canonical_changed"}),
            requested_by: Some(scope.principal_id),
            correlation_id: Uuid::new_v4(),
            idempotency_key: &format!("command:{command_id}"),
        },
    )
    .await?;
    let row = crate::persistence::api_domains::make_canonical(
        &mut tx,
        workshop,
        domain_id,
        &hostname,
        operation_id,
    )
    .await?;
    let public = serde_json::to_value(
        control_api::domains::render_domain(row, true)
            .map_err(|error| ApiError::Internal(error.into()))?,
    )
    .map_err(|error| ApiError::Internal(error.into()))?;
    audit_command(
        &mut tx,
        (Some(scope.principal_id), Some(workshop)),
        "webshop-domain.make-canonical",
        "webshop-domain",
        domain_id.to_string(),
        Uuid::new_v4(),
        command_id,
    )
    .await?;
    tx.complete_command(
        command_id,
        CommandResult {
            operation_id: Some(operation_id),
            response_status: StatusCode::ACCEPTED.as_u16(),
            response_body: Some(&public),
            result_ref: None,
        },
    )
    .await
    .map_err(command_error)?;
    tx.commit().await?;
    Ok((StatusCode::ACCEPTED, Json(public)))
}

pub(super) async fn disconnect(
    State(state): State<DomainsState>,
    Extension(scope): Extension<WorkshopScope>,
    headers: HeaderMap,
    Path((_workshop, domain_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let workshop = scope.workshop_id;
    let version = expected_version(&headers, &format!("webshop-domain-{domain_id}"))?;
    let client_key = idempotency(&headers)?;
    let semantic = json!({"domain_id":domain_id,"version":version});
    let command_scope = format!("workshop:{workshop}:webshop-domain:{domain_id}");
    let mut tx = state.tenant_store().begin(scope.workshop_id).await?;
    revalidate_workshop_scope(&mut tx, &scope).await?;
    let command_id = match tx
        .admit_command(NewCommand {
            actor_user_id: scope.principal_id,
            scope: &command_scope,
            command_kind: "webshop-domain.disconnect",
            idempotency_key: client_key,
            semantic_request: &semantic,
            expected_version: Some(version),
        })
        .await
        .map_err(command_error)?
    {
        CommandAdmission::New { command_id } => command_id,
        CommandAdmission::Replay {
            response_status,
            response_body,
            ..
        } => {
            tx.commit().await?;
            return Ok((
                StatusCode::from_u16(response_status).unwrap_or(StatusCode::ACCEPTED),
                Json(response_body.unwrap_or_else(|| json!({"replayed":true}))),
            ));
        }
        CommandAdmission::InProgress {
            command_id,
            operation_id,
        } => {
            tx.commit().await?;
            return Ok((
                StatusCode::ACCEPTED,
                Json(json!({
                    "command_id":command_id,"operation_id":operation_id,"in_progress":true
                })),
            ));
        }
    };
    if !crate::persistence::api_domains::webshop_enabled(&mut tx, workshop).await? {
        return Err(ApiError::Conflict("The webshop must be enabled first"));
    }
    let was_canonical =
        crate::persistence::api_domains::disconnect_state(&mut tx, workshop, domain_id, version)
            .await?
            .ok_or(ApiError::PreconditionFailed(
                "Only a connected, current custom domain can be disconnected",
            ))?;
    let operation_id = Store::enqueue(
        &mut tx,
        NewOperation {
            kind: OperationKind::WebshopDomainReconcile,
            workshop_id: Some(workshop),
            target_user_id: None,
            desired_epoch: None,
            payload: &json!({
                "domain_id":domain_id,
                "reason":"disconnect",
                "restore_platform_canonical":was_canonical
            }),
            requested_by: Some(scope.principal_id),
            correlation_id: Uuid::new_v4(),
            idempotency_key: &format!("command:{command_id}"),
        },
    )
    .await?;
    let row = crate::persistence::api_domains::mark_disconnecting(
        &mut tx,
        workshop,
        domain_id,
        operation_id,
        was_canonical,
    )
    .await?;
    let public = serde_json::to_value(
        control_api::domains::render_domain(row, true)
            .map_err(|error| ApiError::Internal(error.into()))?,
    )
    .map_err(|error| ApiError::Internal(error.into()))?;
    audit_command(
        &mut tx,
        (Some(scope.principal_id), Some(workshop)),
        "webshop-domain.disconnect",
        "webshop-domain",
        domain_id.to_string(),
        Uuid::new_v4(),
        command_id,
    )
    .await?;
    tx.complete_command(
        command_id,
        CommandResult {
            operation_id: Some(operation_id),
            response_status: StatusCode::ACCEPTED.as_u16(),
            response_body: Some(&public),
            result_ref: None,
        },
    )
    .await
    .map_err(command_error)?;
    tx.commit().await?;
    Ok((StatusCode::ACCEPTED, Json(public)))
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[test]
    fn custom_hostname_normalization_is_idna_safe_and_rejects_unsafe_targets() {
        assert_eq!(
            normalize_custom_hostname(" HTTPS://Atelier-Café.FR./ ", "makersbrain.com"),
            Err("enter a hostname without a path or port")
        );
        assert_eq!(
            normalize_custom_hostname("Atelier-Café.FR.", "makersbrain.com").unwrap(),
            "xn--atelier-caf-lbb.fr"
        );
        assert!(normalize_custom_hostname("127.0.0.1", "makersbrain.com").is_err());
        assert!(normalize_custom_hostname("co.uk", "makersbrain.com").is_err());
        assert!(normalize_custom_hostname("shop.makersbrain.com", "makersbrain.com").is_err());
        for zone in [
            "makersbrain.com",
            "makersbrain.app",
            "makersbrain.net",
            "makersbrain.org",
        ] {
            assert!(normalize_custom_hostname(&format!("shop.{zone}"), "tenant.invalid").is_err());
        }
        assert!(normalize_custom_hostname("shop.example", "makersbrain.com").is_err());
    }

    #[test]
    fn dns_json_txt_matching_handles_quoted_and_split_txt_answers() {
        let payload = json!({"Answer":[
            {"type":1,"data":"192.0.2.1"},
            {"type":16,"data":"\"mb-\" \"verification=abc\""}
        ]});
        assert!(txt_answer_matches(&payload, "mb-verification=abc"));
        assert!(!txt_answer_matches(&payload, "mb-verification=other"));
    }

    #[tokio::test]
    async fn dns_observation_starts_only_after_preflight_commits() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let preflight_events = events.clone();
        let observation_events = events.clone();
        let challenge = control_persistence::api_domains::DomainOwnershipChallenge {
            verification_name: "_mb-challenge.shop.example.test".into(),
            verification_value: "mb-verification=proof".into(),
        };
        let (_, present) = observe_after_preflight(
            async move {
                preflight_events.lock().unwrap().push("preflight_committed");
                Ok(challenge)
            },
            move |_, _| async move {
                observation_events.lock().unwrap().push("dns_observed");
                Ok(true)
            },
        )
        .await
        .unwrap();
        assert!(present);
        assert_eq!(
            *events.lock().unwrap(),
            ["preflight_committed", "dns_observed"]
        );
    }
}
