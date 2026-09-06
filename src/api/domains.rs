use super::*;

use crate::api::state::DomainsState;
use crate::auth::WorkshopScope;
use crate::outbound_http::TraceRequestBuilderExt as _;
use axum::extract::Extension;
use control_api::domains::{DnsObservationError, DomainsError, DomainsScope};
use url::Url;

pub(crate) use control_api::domains::{
    CustomDomainCreateBody, WebshopDomainResponse, normalize_custom_hostname,
};

fn create_idempotency<'a>(
    headers: &'a HeaderMap,
    body: &CustomDomainCreateBody,
    tenant_domain: &str,
) -> ApiResult<&'a str> {
    normalize_custom_hostname(&body.hostname, tenant_domain).map_err(ApiError::Validation)?;
    idempotency(headers)
}

fn versioned_idempotency(headers: &HeaderMap, domain_id: Uuid) -> ApiResult<(i64, &str)> {
    let expected = expected_version(headers, &format!("webshop-domain-{domain_id}"))?;
    Ok((expected, idempotency(headers)?))
}

fn application_scope(scope: &WorkshopScope) -> DomainsScope {
    DomainsScope {
        workshop_id: scope.workshop_id,
        principal_id: scope.principal_id,
        role: scope.role,
        authority_epoch: scope.authority_epoch,
        permission: scope.permission,
    }
}

fn domains_error(error: DomainsError) -> ApiError {
    match error {
        DomainsError::Validation(message) => ApiError::Validation(message),
        DomainsError::NotFound => ApiError::NotFound,
        DomainsError::Forbidden => ApiError::Forbidden,
        DomainsError::WebshopDisabled => ApiError::Conflict("The webshop must be enabled first"),
        DomainsError::HostnameConflict => ApiError::Conflict("This hostname is already claimed"),
        DomainsError::PreconditionFailed(message) => ApiError::PreconditionFailed(message),
        DomainsError::Dns(DnsObservationError::Unavailable) => {
            ApiError::Conflict("DNS verification is temporarily unavailable")
        }
        DomainsError::Dns(DnsObservationError::InvalidResponse) => {
            ApiError::Conflict("DNS verification returned an invalid response")
        }
        DomainsError::Command(error) => command_error(error),
        DomainsError::Persistence(error) => ApiError::from(error),
        DomainsError::ContractDrift => {
            ApiError::Internal(anyhow::anyhow!("custom-domain application contract drift"))
        }
    }
}

struct RootDnsObserver(reqwest::Client);

impl control_persistence::api_domains::DomainOwnershipObserver for RootDnsObserver {
    type Error = DnsObservationError;

    async fn ownership_txt_present(
        &self,
        name: String,
        expected: String,
    ) -> Result<bool, DnsObservationError> {
        let mut endpoint = Url::parse("https://cloudflare-dns.com/dns-query")
            .map_err(|_| DnsObservationError::Unavailable)?;
        endpoint
            .query_pairs_mut()
            .append_pair("name", &name)
            .append_pair("type", "TXT");
        let response = self
            .0
            .get(endpoint)
            .header(header::ACCEPT, "application/dns-json")
            .with_current_trace_context()
            .send()
            .await
            .map_err(|_| DnsObservationError::Unavailable)?;
        if !response.status().is_success() {
            return Err(DnsObservationError::Unavailable);
        }
        let payload = response
            .json::<Value>()
            .await
            .map_err(|_| DnsObservationError::InvalidResponse)?;
        Ok(control_api::domains::txt_answer_matches(
            &payload, &expected,
        ))
    }
}

pub(super) async fn list(
    State(state): State<DomainsState>,
    Extension(scope): Extension<WorkshopScope>,
) -> ApiResult<Json<Vec<WebshopDomainResponse>>> {
    control_api::domains::list(state.application(), application_scope(&scope))
        .await
        .map(Json)
        .map_err(domains_error)
}

pub(super) async fn create(
    State(state): State<DomainsState>,
    Extension(scope): Extension<WorkshopScope>,
    headers: HeaderMap,
    Json(body): Json<CustomDomainCreateBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let key = create_idempotency(&headers, &body, state.tenant_domain())?;
    let result =
        control_api::domains::create(state.application(), application_scope(&scope), key, body)
            .await
            .map_err(domains_error)?;
    Ok((result.status, Json(result.body)))
}

pub(super) async fn verify(
    State(state): State<DomainsState>,
    Extension(scope): Extension<WorkshopScope>,
    headers: HeaderMap,
    Path((_workshop, domain_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let key = idempotency(&headers)?;
    let observer = RootDnsObserver(state.dns_client().clone());
    let result = control_api::domains::verify(
        state.application(),
        &observer,
        application_scope(&scope),
        domain_id,
        key,
        crate::telemetry::current_trace_context(),
    )
    .await
    .map_err(domains_error)?;
    Ok((result.status, Json(result.body)))
}

pub(super) async fn make_canonical(
    State(state): State<DomainsState>,
    Extension(scope): Extension<WorkshopScope>,
    headers: HeaderMap,
    Path((_workshop, domain_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let (expected, key) = versioned_idempotency(&headers, domain_id)?;
    let result = control_api::domains::make_canonical(
        state.application(),
        application_scope(&scope),
        domain_id,
        expected,
        key,
        crate::telemetry::current_trace_context(),
    )
    .await
    .map_err(domains_error)?;
    Ok((result.status, Json(result.body)))
}

pub(super) async fn disconnect(
    State(state): State<DomainsState>,
    Extension(scope): Extension<WorkshopScope>,
    headers: HeaderMap,
    Path((_workshop, domain_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let (expected, key) = versioned_idempotency(&headers, domain_id)?;
    let result = control_api::domains::disconnect(
        state.application(),
        application_scope(&scope),
        domain_id,
        expected,
        key,
        crate::telemetry::current_trace_context(),
    )
    .await
    .map_err(domains_error)?;
    Ok((result.status, Json(result.body)))
}

#[cfg(test)]
mod tests {
    use axum::http::{HeaderValue, header};

    use super::*;

    #[test]
    fn create_rejects_hostname_before_missing_idempotency_key() {
        let error = create_idempotency(
            &HeaderMap::new(),
            &CustomDomainCreateBody {
                hostname: "https://shop.example.test/path".into(),
            },
            "tenant.example.test",
        )
        .unwrap_err();
        assert!(matches!(
            error,
            ApiError::Validation("enter a hostname without a path or port")
        ));
    }

    #[test]
    fn versioned_mutations_reject_if_match_before_missing_idempotency_key() {
        let domain_id = Uuid::new_v4();
        let error = versioned_idempotency(&HeaderMap::new(), domain_id).unwrap_err();
        assert!(matches!(
            error,
            ApiError::Precondition("If-Match is required")
        ));

        let mut headers = HeaderMap::new();
        headers.insert(header::IF_MATCH, HeaderValue::from_static("\"wrong-v1\""));
        let error = versioned_idempotency(&headers, domain_id).unwrap_err();
        assert!(matches!(
            error,
            ApiError::PreconditionFailed("If-Match does not match this resource")
        ));
    }
}
