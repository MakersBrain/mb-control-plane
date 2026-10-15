use super::*;

use async_trait::async_trait;
#[cfg(test)]
use axum::Json;
use axum::extract::rejection::RawPathParamsRejection;
use axum::extract::{RawPathParams, Request as AxumRequest};
use axum::routing::MethodRouter;
use control_api::authentication::WorkshopRouteMembership;
pub(crate) use control_api::authentication::{PlatformPermission, Principal, VerifiedToken};
pub(crate) use control_api::composition::{
    InternalRouteAccess, InternalRouteAuthority, PlatformScope, WorkshopScope,
};
use control_api::router::{PublicRouteSpec, RouteAccess};
#[cfg(test)]
use control_domain::WorkshopPermission;

use control_persistence::api_internal::InternalPersistence;

fn platform_error(error: control_api::platform::PlatformError) -> ApiError {
    match error {
        control_api::platform::PlatformError::Forbidden => ApiError::Forbidden,
        control_api::platform::PlatformError::Validation(message) => ApiError::Validation(message),
        control_api::platform::PlatformError::NotFound => ApiError::NotFound,
        control_api::platform::PlatformError::Gone(message) => ApiError::Gone(message),
        control_api::platform::PlatformError::Conflict(message) => ApiError::Conflict(message),
        control_api::platform::PlatformError::Precondition(message) => {
            ApiError::Precondition(message)
        }
        control_api::platform::PlatformError::PreconditionFailed(message) => {
            ApiError::PreconditionFailed(message)
        }
        error => ApiError::Internal(error.into()),
    }
}

pub(super) fn internal_state(state: &AppState) -> control_api::internal::InternalState {
    control_api::internal::InternalState::new(
        InternalPersistence::new(
            control_persistence::Store::from_existing_pool(state.store.pool().clone()),
            state.tenant_store.clone(),
        ),
        state.tenant_domain.clone(),
        Arc::new(control_api::trace_context::current_trace_context),
    )
}

struct RootInternalEffects(Arc<AppState>);

pub(super) fn internal_effects(
    state: Arc<AppState>,
) -> Arc<dyn control_api::internal::InternalEffects> {
    Arc::new(RootInternalEffects(state))
}

impl control_api::internal::InternalEffects for RootInternalEffects {
    fn verify_id_token<'a>(
        &'a self,
        command: &'a control_api::internal::VerifyIdTokenCommand,
    ) -> control_api::internal::EffectFuture<'a, String> {
        Box::pin(async move {
            self.0
                .auth
                .verify_id_token(
                    command.id_token(),
                    command.access_token(),
                    command.nonce(),
                    command.audience(),
                )
                .await
                .map(|identity| identity.subject)
                .map_err(|error| match error {
                    control_api::authentication::AuthenticationError::Unauthenticated => {
                        control_api::internal::InternalEffectError::Unauthorized
                    }
                    control_api::authentication::AuthenticationError::MetadataUnavailable
                    | control_api::authentication::AuthenticationError::InvalidClient
                    | control_api::authentication::AuthenticationError::Persistence => {
                        control_api::internal::InternalEffectError::Unavailable
                    }
                })
        })
    }

    fn product_lookup<'a>(
        &'a self,
        provider: &'a str,
        gtin14: &'a str,
    ) -> control_api::internal::EffectFuture<'a, Value> {
        Box::pin(async move {
            self.0
                .transport
                .extraction_broker
                .product_lookup(provider, gtin14)
                .await
                .map_err(|_| control_api::internal::InternalEffectError::Unavailable)
        })
    }
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InternalRouteSpec {
    pub path: &'static str,
    pub method: &'static str,
    pub handler: &'static str,
    pub access: InternalRouteAccess,
}

#[async_trait]
pub(crate) trait InternalRouteAuthorizationLookup: Send + Sync {
    async fn authorize_internal_route(
        &self,
        access: InternalRouteAccess,
        workshop_id: Option<Uuid>,
        headers: &HeaderMap,
    ) -> ApiResult<()>;
}

#[async_trait]
impl InternalRouteAuthorizationLookup for AppState {
    async fn authorize_internal_route(
        &self,
        access: InternalRouteAccess,
        workshop_id: Option<Uuid>,
        headers: &HeaderMap,
    ) -> ApiResult<()> {
        match access {
            InternalRouteAccess::TenantBridgePath => {
                let workshop_id = workshop_id.ok_or_else(|| {
                    ApiError::Internal(anyhow::anyhow!(
                        "path-scoped tenant bridge route has no workshop id"
                    ))
                })?;
                control_api::internal::authorize_tenant_bridge(
                    &control_persistence::api_internal::TenantBridgeCredentialStore::new(
                        self.store.clone(),
                    ),
                    workshop_id,
                    headers
                        .get(header::AUTHORIZATION)
                        .and_then(|value| value.to_str().ok()),
                    |reference| {
                        control_runtime_secrets::SecretReferenceResolver
                            .resolve(reference)
                            .ok()
                    },
                )
                .await
                .map_err(Into::into)
            }
            InternalRouteAccess::TenantBridgeBody => Err(ApiError::Internal(anyhow::anyhow!(
                "body-scoped tenant bridge route was passed to authorization middleware"
            ))),
            InternalRouteAccess::InternalService => super::internal(self, headers),
            InternalRouteAccess::MailEventGateway => super::mail_event_gateway(self, headers),
            InternalRouteAccess::ReleasePublisher => super::release_publisher(self, headers),
            InternalRouteAccess::MetricsReader => super::metrics_reader(self, headers),
        }
    }
}

#[async_trait]
pub(crate) trait RouteAuthorizationLookup: Send + Sync {
    async fn verify_bearer(&self, headers: &HeaderMap) -> ApiResult<VerifiedToken>;
    async fn principal(&self, headers: &HeaderMap) -> ApiResult<Principal>;
    async fn membership(
        &self,
        principal_id: Uuid,
        workshop_id: Uuid,
    ) -> ApiResult<WorkshopRouteMembership>;
    async fn platform_roles(&self, principal: &Principal) -> ApiResult<Vec<String>>;
}

#[async_trait]
impl RouteAuthorizationLookup for AppState {
    async fn verify_bearer(&self, headers: &HeaderMap) -> ApiResult<VerifiedToken> {
        self.auth.verify_headers(headers).await.map_err(Into::into)
    }

    async fn principal(&self, headers: &HeaderMap) -> ApiResult<Principal> {
        super::principal(self, headers).await
    }

    async fn membership(
        &self,
        principal_id: Uuid,
        workshop_id: Uuid,
    ) -> ApiResult<WorkshopRouteMembership> {
        control_api::authentication::workshop_route_membership(
            &control_persistence::api_authentication::AuthenticationStore::new(self.store.clone()),
            principal_id,
            workshop_id,
        )
        .await
        .map_err(Into::into)
    }

    async fn platform_roles(&self, principal: &Principal) -> ApiResult<Vec<String>> {
        super::platform_roles(self, principal).await
    }
}

#[derive(Clone)]
struct RouteAuthorization {
    lookup: Arc<dyn RouteAuthorizationLookup>,
    access: RouteAccess,
}

async fn enforce_route_access(
    State(authorization): State<RouteAuthorization>,
    raw_path: Result<RawPathParams, RawPathParamsRejection>,
    headers: HeaderMap,
    mut request: AxumRequest,
    next: axum::middleware::Next,
) -> Response {
    let result = authorize_request(&authorization, raw_path.as_ref().ok(), &headers).await;
    match result {
        Ok(RouteIdentity::Verified(token)) => {
            request.extensions_mut().insert(token);
        }
        Ok(RouteIdentity::Principal(principal)) => {
            request.extensions_mut().insert(principal);
        }
        Ok(RouteIdentity::Workshop { principal, scope }) => {
            request.extensions_mut().insert(principal);
            request.extensions_mut().insert(scope);
        }
        Ok(RouteIdentity::Platform { principal, scope }) => {
            request.extensions_mut().insert(principal);
            request.extensions_mut().insert(scope);
        }
        Err(error) => return error.into_response(),
    }
    next.run(request).await
}

enum RouteIdentity {
    Verified(VerifiedToken),
    Principal(Principal),
    Workshop {
        principal: Principal,
        scope: WorkshopScope,
    },
    Platform {
        principal: Principal,
        scope: PlatformScope,
    },
}

async fn authorize_request(
    authorization: &RouteAuthorization,
    raw_path: Option<&RawPathParams>,
    headers: &HeaderMap,
) -> ApiResult<RouteIdentity> {
    match authorization.access {
        RouteAccess::Public => Err(ApiError::Internal(anyhow::anyhow!(
            "public route was passed to authorization middleware"
        ))),
        RouteAccess::VerifiedBearer => authorization
            .lookup
            .verify_bearer(headers)
            .await
            .map(RouteIdentity::Verified),
        RouteAccess::Authenticated => authorization
            .lookup
            .principal(headers)
            .await
            .map(RouteIdentity::Principal),
        RouteAccess::Workshop(permission) => {
            let principal = authorization.lookup.principal(headers).await?;
            let workshop_id = workshop_id(raw_path)?;
            let authority = authorization
                .lookup
                .membership(principal.user_id, workshop_id)
                .await?;
            if !authority.role().allows(permission) {
                return Err(ApiError::Forbidden);
            }
            Ok(RouteIdentity::Workshop {
                scope: WorkshopScope {
                    workshop_id,
                    principal_id: principal.user_id,
                    role: authority.role(),
                    authority_epoch: authority.authority_epoch(),
                    permission,
                },
                principal,
            })
        }
        RouteAccess::Platform(permission) => {
            let principal = authorization.lookup.principal(headers).await?;
            let roles = authorization.lookup.platform_roles(&principal).await?;
            if !permission.allows(&roles) {
                return Err(ApiError::Forbidden);
            }
            Ok(RouteIdentity::Platform {
                scope: PlatformScope::new(principal.clone(), permission),
                principal,
            })
        }
    }
}

fn workshop_id(raw_path: Option<&RawPathParams>) -> ApiResult<Uuid> {
    let raw = raw_path
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("workshop route has no path state")))?;
    let value = raw
        .iter()
        .find_map(|(name, value)| (name == "id").then_some(value))
        .ok_or_else(|| {
            ApiError::Internal(anyhow::anyhow!(
                "workshop route does not declare an id path parameter"
            ))
        })?;
    value
        .parse()
        .map_err(|_| ApiError::Validation("workshop id must be a UUID"))
}

#[cfg(test)]
fn guarded_method<S>(
    method: MethodRouter<S>,
    lookup: Arc<dyn RouteAuthorizationLookup>,
    access: RouteAccess,
) -> MethodRouter<S>
where
    S: Clone + Send + Sync + 'static,
{
    if access == RouteAccess::Public {
        method
    } else {
        method.route_layer(axum::middleware::from_fn_with_state(
            RouteAuthorization { lookup, access },
            enforce_route_access,
        ))
    }
}

#[derive(Clone)]
struct CurrentIdentityAdapter {
    lookup: Arc<dyn RouteAuthorizationLookup>,
}

#[async_trait]
impl control_api::identity::CurrentIdentityCapability for CurrentIdentityAdapter {
    async fn platform_roles(
        &self,
        principal: &Principal,
    ) -> Result<Vec<String>, control_api::identity::CurrentIdentityError> {
        self.lookup
            .platform_roles(principal)
            .await
            .map_err(|error| match error {
                ApiError::NotFound => control_api::identity::CurrentIdentityError::NotFound,
                ApiError::Internal(error) => {
                    let (classes, truncated) = crate::error_reporting::safe_anyhow_chain(&error);
                    control_api::identity::CurrentIdentityError::Internal(
                        control_api::error::BoundedInternalError::new(classes, truncated),
                    )
                }
                _ => control_api::identity::CurrentIdentityError::Internal(
                    control_api::error::BoundedInternalError::new(["internal"], false),
                ),
            })
    }
}

fn current_identity_router<S>(lookup: Arc<dyn RouteAuthorizationLookup>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let spec = control_api::identity::me_route_spec();
    control_api::identity::me_router::<S>(Arc::new(CurrentIdentityAdapter {
        lookup: lookup.clone(),
    }))
    .route_layer(axum::middleware::from_fn_with_state(
        RouteAuthorization {
            lookup,
            access: spec.access,
        },
        enforce_route_access,
    ))
}

fn identity_link_router<S>(
    lookup: Arc<dyn RouteAuthorizationLookup>,
    state: Arc<control_api::identity::IdentityLinkState>,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let spec = control_api::identity::link_route_spec();
    control_api::identity::link_router::<S>(state).route_layer(
        axum::middleware::from_fn_with_state(
            RouteAuthorization {
                lookup,
                access: spec.access,
            },
            enforce_route_access,
        ),
    )
}

fn operation_router<S>(
    lookup: Arc<dyn RouteAuthorizationLookup>,
    state: Arc<control_api::operations::OperationState>,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    control_api::operations::router::<S>(state).route_layer(axum::middleware::from_fn_with_state(
        RouteAuthorization {
            lookup,
            access: RouteAccess::Authenticated,
        },
        enforce_route_access,
    ))
}

async fn bridge_platform_read_authority(
    State(state): State<Arc<control_api::platform::PlatformReadState>>,
    Extension(scope): Extension<PlatformScope>,
    mut request: AxumRequest,
    next: axum::middleware::Next,
) -> Response {
    let authority = match state.authorize(scope.principal(), scope.permission()).await {
        Ok(authority) => authority,
        Err(error) => return platform_error(error).into_response(),
    };
    request.extensions_mut().insert(authority);
    next.run(request).await
}

async fn bridge_platform_mutation_authority(
    State(state): State<Arc<control_api::platform::PlatformMutationState>>,
    Extension(scope): Extension<PlatformScope>,
    mut request: AxumRequest,
    next: axum::middleware::Next,
) -> Response {
    let authority = match state.authorize(scope.principal(), scope.permission()).await {
        Ok(authority) => authority,
        Err(error) => return platform_error(error).into_response(),
    };
    request.extensions_mut().insert(authority);
    next.run(request).await
}

async fn bridge_privacy_mutation_authority(
    State(state): State<Arc<control_api::platform::PrivacyMutationState>>,
    Extension(scope): Extension<PlatformScope>,
    mut request: AxumRequest,
    next: axum::middleware::Next,
) -> Response {
    let authority = match state.authorize(scope.principal(), scope.permission()).await {
        Ok(authority) => authority,
        Err(error) => return platform_error(error).into_response(),
    };
    request.extensions_mut().insert(authority);
    next.run(request).await
}

async fn bridge_release_mutation_authority(
    State(state): State<Arc<control_api::platform::ReleaseMutationState>>,
    Extension(scope): Extension<PlatformScope>,
    mut request: AxumRequest,
    next: axum::middleware::Next,
) -> Response {
    let authority = match state.authorize(scope.principal(), scope.permission()).await {
        Ok(authority) => authority,
        Err(error) => return platform_error(error).into_response(),
    };
    request.extensions_mut().insert(authority);
    next.run(request).await
}

fn platform_mutation_router<S>(
    lookup: Arc<dyn RouteAuthorizationLookup>,
    state: Arc<control_api::platform::PlatformMutationState>,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let [list, grant, _revoke] = control_api::platform::mutation_route_specs();
    let reads = control_api::platform::roles_router::<S>(state.clone())
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            bridge_platform_mutation_authority,
        ))
        .route_layer(axum::middleware::from_fn_with_state(
            RouteAuthorization {
                lookup: lookup.clone(),
                access: list.access,
            },
            enforce_route_access,
        ));
    let mutations = control_api::platform::role_mutation_router::<S>(state.clone())
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            bridge_platform_mutation_authority,
        ))
        .route_layer(axum::middleware::from_fn_with_state(
            RouteAuthorization {
                lookup: lookup.clone(),
                access: grant.access,
            },
            enforce_route_access,
        ));
    let [deletion, reconcile] = control_api::platform::workshop_mutation_route_specs();
    let deletion_router = control_api::platform::workshop_deletion_router::<S>(state.clone())
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            bridge_platform_mutation_authority,
        ))
        .route_layer(axum::middleware::from_fn_with_state(
            RouteAuthorization {
                lookup: lookup.clone(),
                access: deletion.access,
            },
            enforce_route_access,
        ));
    let reconcile_router = control_api::platform::workshop_reconcile_router::<S>(state.clone())
        .route_layer(axum::middleware::from_fn_with_state(
            state,
            bridge_platform_mutation_authority,
        ))
        .route_layer(axum::middleware::from_fn_with_state(
            RouteAuthorization {
                lookup,
                access: reconcile.access,
            },
            enforce_route_access,
        ));
    reads
        .merge(mutations)
        .merge(deletion_router)
        .merge(reconcile_router)
}

fn platform_read_router<S>(
    lookup: Arc<dyn RouteAuthorizationLookup>,
    state: Arc<control_api::platform::PlatformReadState>,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let router = control_api::platform::read_router::<S>(state.clone());
    router
        .route_layer(axum::middleware::from_fn_with_state(
            state,
            bridge_platform_read_authority,
        ))
        .route_layer(axum::middleware::from_fn_with_state(
            RouteAuthorization {
                lookup,
                access: RouteAccess::Platform(PlatformPermission::ViewPlatform),
            },
            enforce_route_access,
        ))
}

fn privacy_read_router<S>(
    lookup: Arc<dyn RouteAuthorizationLookup>,
    state: Arc<control_api::platform::PlatformReadState>,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let [overview, _platform_requests, requests, _request] =
        control_api::platform::privacy_read_route_specs();
    let platform = control_api::platform::platform_privacy_read_router::<S>(state.clone())
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            bridge_platform_read_authority,
        ))
        .route_layer(axum::middleware::from_fn_with_state(
            RouteAuthorization {
                lookup: lookup.clone(),
                access: overview.access,
            },
            enforce_route_access,
        ));
    let subject = control_api::platform::privacy_request_read_router::<S>(state).route_layer(
        axum::middleware::from_fn_with_state(
            RouteAuthorization {
                lookup,
                access: requests.access,
            },
            enforce_route_access,
        ),
    );
    platform.merge(subject)
}

fn privacy_mutation_router<S>(
    lookup: Arc<dyn RouteAuthorizationLookup>,
    state: Arc<control_api::platform::PrivacyMutationState>,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let [
        retention,
        decision,
        processor,
        incident,
        assessment,
        hold,
        release,
    ] = control_api::platform::privacy_mutation_route_specs();
    let route =
        |router: Router<S>, access: RouteAccess, lookup: Arc<dyn RouteAuthorizationLookup>| {
            router
                .route_layer(axum::middleware::from_fn_with_state(
                    state.clone(),
                    bridge_privacy_mutation_authority,
                ))
                .route_layer(axum::middleware::from_fn_with_state(
                    RouteAuthorization { lookup, access },
                    enforce_route_access,
                ))
        };
    let retention_router = route(
        control_api::platform::privacy_retention_router::<S>(state.clone()),
        retention.access,
        lookup.clone(),
    );
    let review_router = route(
        control_api::platform::privacy_review_router::<S>(state.clone()),
        decision.access,
        lookup.clone(),
    );
    let security_router = route(
        control_api::platform::privacy_security_response_router::<S>(state.clone()),
        incident.access,
        lookup.clone(),
    );
    let assessment_router = route(
        control_api::platform::privacy_incident_assessment_router::<S>(state.clone()),
        assessment.access,
        lookup.clone(),
    );
    let request_creation_router = control_api::platform::privacy_request_creation_router::<S>(
        state.clone(),
    )
    .route_layer(axum::middleware::from_fn_with_state(
        RouteAuthorization {
            lookup: lookup.clone(),
            access: RouteAccess::Authenticated,
        },
        enforce_route_access,
    ));
    let export_consume_router = control_api::platform::privacy_export_consume_router::<S>(state)
        .route_layer(axum::middleware::from_fn_with_state(
            RouteAuthorization {
                lookup: lookup.clone(),
                access: RouteAccess::Authenticated,
            },
            enforce_route_access,
        ));
    let _ = (processor, hold, release);
    retention_router
        .merge(review_router)
        .merge(security_router)
        .merge(assessment_router)
        .merge(request_creation_router)
        .merge(export_consume_router)
}

fn release_mutation_router<S>(
    lookup: Arc<dyn RouteAuthorizationLookup>,
    state: Arc<control_api::platform::ReleaseMutationState>,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let reads = control_api::platform::release_build_read_router::<S>(state.clone())
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            bridge_release_mutation_authority,
        ))
        .route_layer(axum::middleware::from_fn_with_state(
            RouteAuthorization {
                lookup: lookup.clone(),
                access: RouteAccess::Platform(PlatformPermission::ViewPlatform),
            },
            enforce_route_access,
        ));
    let writes = control_api::platform::release_mutation_router::<S>(state.clone())
        .route_layer(axum::middleware::from_fn_with_state(
            state,
            bridge_release_mutation_authority,
        ))
        .route_layer(axum::middleware::from_fn_with_state(
            RouteAuthorization {
                lookup,
                access: RouteAccess::Platform(PlatformPermission::OperateFleet),
            },
            enforce_route_access,
        ));
    reads.merge(writes)
}

async fn bridge_email_domain_scope(
    mut request: AxumRequest,
    next: axum::middleware::Next,
) -> Response {
    let Some(scope) = request.extensions().get::<WorkshopScope>().cloned() else {
        return ApiError::Internal(anyhow::anyhow!("email-domain route authority is missing"))
            .into_response();
    };
    request
        .extensions_mut()
        .insert(control_api::email_domains::EmailDomainsScope {
            workshop_id: scope.workshop_id,
            principal_id: scope.principal_id,
            role: scope.role,
            authority_epoch: scope.authority_epoch,
            permission: scope.permission,
        });
    next.run(request).await
}

fn email_domains_router<S>(
    lookup: Arc<dyn RouteAuthorizationLookup>,
    state: Arc<control_api::email_domains::EmailDomainsState>,
    trace: control_api::email_domains::TraceContextSupplier,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let [list, create, _, _] = control_api::email_domains::route_specs();
    let bridge = axum::middleware::from_fn(bridge_email_domain_scope);
    let reads = control_api::email_domains::list_router::<S>(state.clone())
        .route_layer(bridge.clone())
        .route_layer(axum::middleware::from_fn_with_state(
            RouteAuthorization {
                lookup: lookup.clone(),
                access: list.access,
            },
            enforce_route_access,
        ));
    let mutations = control_api::email_domains::mutation_router::<S>(state, trace)
        .route_layer(bridge)
        .route_layer(axum::middleware::from_fn_with_state(
            RouteAuthorization {
                lookup,
                access: create.access,
            },
            enforce_route_access,
        ));
    reads.merge(mutations)
}

async fn bridge_workshop_scope(mut request: AxumRequest, next: axum::middleware::Next) -> Response {
    let Some(scope) = request.extensions().get::<WorkshopScope>().cloned() else {
        return ApiError::Internal(anyhow::anyhow!("workshop route authority is missing"))
            .into_response();
    };
    request
        .extensions_mut()
        .insert(control_api::workshops::WorkshopScope {
            workshop_id: scope.workshop_id,
            principal_id: scope.principal_id,
            role: scope.role,
            authority_epoch: scope.authority_epoch,
            permission: scope.permission,
        });
    next.run(request).await
}

async fn bridge_smtp_scope(mut request: AxumRequest, next: axum::middleware::Next) -> Response {
    let Some(scope) = request.extensions().get::<WorkshopScope>().cloned() else {
        return ApiError::Internal(anyhow::anyhow!("SMTP route authority is missing"))
            .into_response();
    };
    request
        .extensions_mut()
        .insert(control_api::smtp::SmtpScope {
            workshop_id: scope.workshop_id,
            principal_id: scope.principal_id,
            role: scope.role,
            authority_epoch: scope.authority_epoch,
            permission: scope.permission,
        });
    next.run(request).await
}

async fn bridge_carrier_scope(mut request: AxumRequest, next: axum::middleware::Next) -> Response {
    let Some(scope) = request.extensions().get::<WorkshopScope>().cloned() else {
        return ApiError::Internal(anyhow::anyhow!("carrier route authority is missing"))
            .into_response();
    };
    request
        .extensions_mut()
        .insert(control_api::carrier_secrets::CarrierScope {
            workshop_id: scope.workshop_id,
            principal_id: scope.principal_id,
            role: scope.role,
            authority_epoch: scope.authority_epoch,
            permission: scope.permission,
        });
    next.run(request).await
}

async fn bridge_recovery_scope(mut request: AxumRequest, next: axum::middleware::Next) -> Response {
    let Some(scope) = request.extensions().get::<WorkshopScope>().cloned() else {
        return ApiError::Internal(anyhow::anyhow!("recovery route authority is missing"))
            .into_response();
    };
    request
        .extensions_mut()
        .insert(control_api::recovery::RecoveryScope {
            workshop_id: scope.workshop_id,
            principal_id: scope.principal_id,
            role: scope.role,
            authority_epoch: scope.authority_epoch,
            permission: scope.permission,
        });
    next.run(request).await
}

fn recovery_router<S>(
    lookup: Arc<dyn RouteAuthorizationLookup>,
    state: Arc<control_api::recovery::RecoveryState>,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let [database, snapshot, _backup, _download, _restore, _duplicate] =
        control_api::recovery::route_specs();
    let reads = control_api::recovery::read_router::<S>(state.clone())
        .route_layer(axum::middleware::from_fn(bridge_recovery_scope))
        .route_layer(axum::middleware::from_fn_with_state(
            RouteAuthorization {
                lookup: lookup.clone(),
                access: database.access,
            },
            enforce_route_access,
        ));
    let mutations = control_api::recovery::mutation_router::<S>(state)
        .route_layer(axum::middleware::from_fn(bridge_recovery_scope))
        .route_layer(axum::middleware::from_fn_with_state(
            RouteAuthorization {
                lookup,
                access: snapshot.access,
            },
            enforce_route_access,
        ));
    reads.merge(mutations)
}

fn carrier_secrets_router<S>(
    lookup: Arc<dyn RouteAuthorizationLookup>,
    state: Arc<control_api::carrier_secrets::http::CarrierHttpState>,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let [list, upsert, targets, delete] = control_api::carrier_secrets::http::route_specs();
    let reads = control_api::carrier_secrets::http::read_router::<S>(state.clone())
        .route_layer(axum::middleware::from_fn(bridge_carrier_scope))
        .route_layer(axum::middleware::from_fn_with_state(
            RouteAuthorization {
                lookup: lookup.clone(),
                access: list.access,
            },
            enforce_route_access,
        ));
    let mutations = control_api::carrier_secrets::http::mutation_router::<S>(state)
        .route_layer(axum::middleware::from_fn(bridge_carrier_scope))
        .route_layer(axum::middleware::from_fn_with_state(
            RouteAuthorization {
                lookup,
                access: upsert.access,
            },
            enforce_route_access,
        ));
    let _ = (targets, delete);
    reads.merge(mutations)
}

fn smtp_router<S>(
    lookup: Arc<dyn RouteAuthorizationLookup>,
    state: Arc<control_api::smtp::SmtpState>,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let [read, configure, _reset] = control_api::smtp::route_specs();
    let bridge = axum::middleware::from_fn(bridge_smtp_scope);
    let reads = control_api::smtp::read_router::<S>(state.clone())
        .route_layer(bridge.clone())
        .route_layer(axum::middleware::from_fn_with_state(
            RouteAuthorization {
                lookup: lookup.clone(),
                access: read.access,
            },
            enforce_route_access,
        ));
    let mutations = control_api::smtp::mutation_router::<S>(state)
        .route_layer(bridge)
        .route_layer(axum::middleware::from_fn_with_state(
            RouteAuthorization {
                lookup,
                access: configure.access,
            },
            enforce_route_access,
        ));
    reads.merge(mutations)
}

#[derive(Clone)]
struct WorkshopRouteProtection {
    lookup: Arc<dyn RouteAuthorizationLookup>,
}

impl<S> control_api::workshops::RouteProtection<S> for WorkshopRouteProtection
where
    S: Clone + Send + Sync + 'static,
{
    fn protect(&self, router: Router<S>, access: RouteAccess) -> Router<S> {
        if access == RouteAccess::Public {
            return router;
        }
        // The last layer added is the outermost, so authorization must be
        // applied after the bridge: the bridge reads the WorkshopScope that
        // enforcement installs, and answers "authority is missing" when it runs
        // first. The domain and webshop routers order these the same way.
        let router = if matches!(access, RouteAccess::Workshop(_)) {
            router.route_layer(axum::middleware::from_fn(bridge_workshop_scope))
        } else {
            router
        };
        router.route_layer(axum::middleware::from_fn_with_state(
            RouteAuthorization {
                lookup: self.lookup.clone(),
                access,
            },
            enforce_route_access,
        ))
    }
}

fn workshops_router<S>(
    lookup: Arc<dyn RouteAuthorizationLookup>,
    state: Arc<control_api::workshops::WorkshopState>,
    origins: control_api::workshops::IntegrationOrigins,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let trace = Arc::new(control_api::trace_context::current_trace_context);
    control_api::workshops::authorized_router(
        state,
        trace,
        origins,
        &WorkshopRouteProtection { lookup },
    )
}

async fn bridge_webshop_domain_scope(
    mut request: AxumRequest,
    next: axum::middleware::Next,
) -> Response {
    let Some(scope) = request.extensions().get::<WorkshopScope>().cloned() else {
        return ApiError::Internal(anyhow::anyhow!("domain route authority is missing"))
            .into_response();
    };
    request
        .extensions_mut()
        .insert(control_api::domains::DomainsScope {
            workshop_id: scope.workshop_id,
            principal_id: scope.principal_id,
            role: scope.role,
            authority_epoch: scope.authority_epoch,
            permission: scope.permission,
        });
    next.run(request).await
}

fn domains_router<S>(
    lookup: Arc<dyn RouteAuthorizationLookup>,
    state: Arc<control_api::domains::DomainsState>,
    trace: control_api::domains::TraceContextSupplier,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let [list, create, _, _, _] = control_api::domains::route_specs();
    let bridge = axum::middleware::from_fn(bridge_webshop_domain_scope);
    let reads = control_api::domains::list_router::<S>(state.clone())
        .route_layer(bridge.clone())
        .route_layer(axum::middleware::from_fn_with_state(
            RouteAuthorization {
                lookup: lookup.clone(),
                access: list.access,
            },
            enforce_route_access,
        ));
    let mutations = control_api::domains::mutation_router::<S>(state, trace)
        .route_layer(bridge)
        .route_layer(axum::middleware::from_fn_with_state(
            RouteAuthorization {
                lookup,
                access: create.access,
            },
            enforce_route_access,
        ));
    reads.merge(mutations)
}

async fn bridge_webshop_workshop_scope(
    mut request: AxumRequest,
    next: axum::middleware::Next,
) -> Response {
    let Some(scope) = request.extensions().get::<WorkshopScope>().cloned() else {
        return ApiError::Internal(anyhow::anyhow!("webshop route authority is missing"))
            .into_response();
    };
    request
        .extensions_mut()
        .insert(control_api::webshop::WebshopReadScope {
            workshop_id: scope.workshop_id,
            can_manage: scope.role.can_manage_modules(),
        });
    request
        .extensions_mut()
        .insert(control_api::webshop::WebshopMutationScope {
            workshop_id: scope.workshop_id,
            principal_id: scope.principal_id,
            role: scope.role,
            authority_epoch: scope.authority_epoch,
        });
    next.run(request).await
}

async fn bridge_webshop_platform_scope(
    mut request: AxumRequest,
    next: axum::middleware::Next,
) -> Response {
    if request.extensions().get::<PlatformScope>().is_none() {
        return ApiError::Internal(anyhow::anyhow!("webshop platform authority is missing"))
            .into_response();
    }
    request
        .extensions_mut()
        .insert(control_api::webshop::PlatformWebshopScope);
    next.run(request).await
}

fn webshop_router<S>(
    lookup: Arc<dyn RouteAuthorizationLookup>,
    state: Arc<control_api::webshop::WebshopState>,
    trace: control_api::webshop::TraceContextSupplier,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let [platform, read, refresh, _, _] = control_api::webshop::route_specs();
    let platform_routes = control_api::webshop::platform_router::<S>(state.clone())
        .route_layer(axum::middleware::from_fn(bridge_webshop_platform_scope))
        .route_layer(axum::middleware::from_fn_with_state(
            RouteAuthorization {
                lookup: lookup.clone(),
                access: platform.access,
            },
            enforce_route_access,
        ));
    let read_routes = control_api::webshop::workshop_read_router::<S>(state.clone())
        .route_layer(axum::middleware::from_fn(bridge_webshop_workshop_scope))
        .route_layer(axum::middleware::from_fn_with_state(
            RouteAuthorization {
                lookup: lookup.clone(),
                access: read.access,
            },
            enforce_route_access,
        ));
    let mutations = control_api::webshop::mutation_router::<S>(state, trace)
        .route_layer(axum::middleware::from_fn(bridge_webshop_workshop_scope))
        .route_layer(axum::middleware::from_fn_with_state(
            RouteAuthorization {
                lookup,
                access: refresh.access,
            },
            enforce_route_access,
        ));
    platform_routes.merge(read_routes).merge(mutations)
}

#[derive(Clone)]
struct InternalRouteAuthorization {
    lookup: Arc<dyn InternalRouteAuthorizationLookup>,
    access: InternalRouteAccess,
}

async fn enforce_internal_route_access(
    State(authorization): State<InternalRouteAuthorization>,
    raw_path: Result<RawPathParams, RawPathParamsRejection>,
    headers: HeaderMap,
    mut request: AxumRequest,
    next: axum::middleware::Next,
) -> Response {
    let workshop_id = match authorization.access {
        InternalRouteAccess::TenantBridgePath => {
            match internal_workshop_id(raw_path.as_ref().ok()) {
                Ok(workshop_id) => Some(workshop_id),
                Err(error) => return error.into_response(),
            }
        }
        _ => None,
    };
    if let Err(error) = authorization
        .lookup
        .authorize_internal_route(authorization.access, workshop_id, &headers)
        .await
    {
        return error.into_response();
    }
    request.extensions_mut().insert(InternalRouteAuthority::new(
        authorization.access,
        workshop_id,
    ));
    next.run(request).await
}

fn internal_workshop_id(raw_path: Option<&RawPathParams>) -> ApiResult<Uuid> {
    let raw = raw_path.ok_or_else(|| {
        ApiError::Internal(anyhow::anyhow!("tenant bridge route has no path state"))
    })?;
    let value = raw
        .iter()
        .find_map(|(name, value)| (name == "workshop_id").then_some(value))
        .ok_or_else(|| {
            ApiError::Internal(anyhow::anyhow!(
                "tenant bridge route does not declare a workshop_id path parameter"
            ))
        })?;
    value
        .parse()
        .map_err(|_| ApiError::Validation("workshop id must be a UUID"))
}

fn guarded_internal_method<S>(
    method: MethodRouter<S>,
    lookup: Arc<dyn InternalRouteAuthorizationLookup>,
    access: InternalRouteAccess,
) -> MethodRouter<S>
where
    S: Clone + Send + Sync + 'static,
{
    // The carrier-secret resolver carries its workshop identity in a bounded,
    // validated JSON body. Its handler therefore remains the explicit exception
    // that authenticates after extraction; every path/header-scoped route is
    // rejected by middleware before its handler runs.
    if access == InternalRouteAccess::TenantBridgeBody {
        method
    } else {
        method.route_layer(axum::middleware::from_fn_with_state(
            InternalRouteAuthorization { lookup, access },
            enforce_internal_route_access,
        ))
    }
}

async fn bridge_metrics_scope(mut request: AxumRequest, next: axum::middleware::Next) -> Response {
    let authorized = request
        .extensions()
        .get::<InternalRouteAuthority>()
        .is_some_and(|authority| {
            authority
                .require(InternalRouteAccess::MetricsReader, None)
                .is_ok()
        });
    if !authorized {
        return ApiError::Internal(anyhow::anyhow!("metrics route authority is missing"))
            .into_response();
    }
    request
        .extensions_mut()
        .insert(control_api::metrics::MetricsScope);
    next.run(request).await
}

fn metrics_router<S>(
    lookup: Arc<dyn InternalRouteAuthorizationLookup>,
    state: Arc<control_api::metrics::MetricsState>,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    control_api::metrics::router::<S>(state)
        .route_layer(axum::middleware::from_fn(bridge_metrics_scope))
        .route_layer(axum::middleware::from_fn_with_state(
            InternalRouteAuthorization {
                lookup,
                access: InternalRouteAccess::MetricsReader,
            },
            enforce_internal_route_access,
        ))
}

macro_rules! public_routes {
    ($($path:literal => [$($method:ident($handler:path) => $access:ident $(($permission:ident))?),+ $(,)?];)*) => {
        #[expect(
            clippy::too_many_arguments,
            reason = "route composition receives one reviewed state per package-owned route family"
        )]
        pub(super) fn build(
            lookup: Arc<dyn RouteAuthorizationLookup>,
            identity_link: Arc<control_api::identity::IdentityLinkState>,
            operations: Arc<control_api::operations::OperationState>,
            workshops: Arc<control_api::workshops::WorkshopState>,
            workshop_origins: control_api::workshops::IntegrationOrigins,
            email_domains: Arc<control_api::email_domains::EmailDomainsState>,
            smtp: Arc<control_api::smtp::SmtpState>,
            recovery: Arc<control_api::recovery::RecoveryState>,
            carrier_secrets: Arc<control_api::carrier_secrets::http::CarrierHttpState>,
            domains: Arc<control_api::domains::DomainsState>,
            webshop: Arc<control_api::webshop::WebshopState>,
            platform_read: Arc<control_api::platform::PlatformReadState>,
            platform_mutation: Arc<control_api::platform::PlatformMutationState>,
            platform_privacy_mutation: Arc<control_api::platform::PrivacyMutationState>,
            platform_release_mutation: Arc<control_api::platform::ReleaseMutationState>,
        ) -> Router<Arc<AppState>> {
            let router = control_api::router::version_router::<Arc<AppState>>()
                .merge(current_identity_router(lookup.clone()))
                .merge(identity_link_router(lookup.clone(), identity_link))
                .merge(operation_router(lookup.clone(), operations))
                .merge(workshops_router(
                    lookup.clone(),
                    workshops,
                    workshop_origins,
                ));
            let mut router = router.merge(email_domains_router(
                lookup.clone(),
                email_domains,
                Arc::new(control_api::trace_context::current_trace_context),
            ));
            router = router.merge(smtp_router(lookup.clone(), smtp));
            router = router.merge(recovery_router(lookup.clone(), recovery));
            router = router.merge(carrier_secrets_router(lookup.clone(), carrier_secrets));
            router = router.merge(domains_router(
                lookup.clone(),
                domains,
                Arc::new(control_api::trace_context::current_trace_context),
            ));
            router = router.merge(webshop_router(
                lookup.clone(),
                webshop,
                Arc::new(control_api::trace_context::current_trace_context),
            ));
            let mut router =
                router.merge(privacy_read_router(lookup.clone(), platform_read.clone()));
            router = router.merge(platform_read_router(lookup.clone(), platform_read));
            router = router.merge(platform_mutation_router(lookup.clone(), platform_mutation));
            router = router.merge(privacy_mutation_router(
                lookup.clone(),
                platform_privacy_mutation,
            ));
            router = router.merge(release_mutation_router(
                lookup.clone(),
                platform_release_mutation,
            ));
            router
        }

        pub(crate) fn specs() -> Vec<PublicRouteSpec> {
            let mut specs = vec![
                control_api::router::version_route_spec(),
                control_api::identity::me_route_spec(),
                control_api::identity::link_route_spec(),
            ];
            specs.extend(control_api::platform::read_route_specs());
            specs.extend(control_api::platform::privacy_read_route_specs());
            specs.extend(control_api::platform::mutation_route_specs());
            specs.extend(control_api::platform::workshop_mutation_route_specs());
            specs.extend(control_api::platform::privacy_mutation_route_specs());
            specs.extend(control_api::platform::release_mutation_route_specs());
            specs.extend([
                control_api::platform::privacy_request_creation_route_spec(),
                control_api::platform::privacy_export_consume_route_spec(),
            ]);
            let privacy_export_index = specs
                .iter()
                .position(|spec| spec.path == "/v1/privacy/requests/{id}/export")
                .expect("privacy export route remains registered")
                + 1;
            let workshop_index = privacy_export_index;
            specs.splice(
                workshop_index..workshop_index,
                control_api::workshops::route_specs(),
            );
            let email_index = specs
                .iter()
                .position(|spec| spec.handler == "workshops::enable_module")
                .expect("workshop module-enable route remains registered")
                + 1;
            specs.splice(
                email_index..email_index,
                control_api::recovery::route_specs(),
            );
            specs.splice(email_index..email_index, control_api::smtp::route_specs());
            specs.splice(
                email_index..email_index,
                control_api::email_domains::route_specs(),
            );
            specs.splice(
                email_index..email_index,
                control_api::domains::route_specs(),
            );
            let platform_webshop_index = specs
                .iter()
                .position(|spec| spec.path == "/v1/platform/workshops/{id}/deletion")
                .expect("platform deletion route remains registered");
            specs.insert(
                platform_webshop_index,
                control_api::webshop::route_specs()[0],
            );
            let platform_dashboard_index = specs
                .iter()
                .position(|spec| spec.path == "/v1/platform/workshops/{id}/deletion")
                .expect("platform deletion route remains registered");
            specs.splice(
                platform_dashboard_index..platform_dashboard_index,
                control_api::platform::dashboard_route_specs(),
            );
            let workshop_webshop_index = specs
                .iter()
                .position(|spec| spec.path == "/v1/workshops/{id}/database")
                .unwrap_or_else(|| {
                    specs
                        .iter()
                        .position(|spec| spec.handler == "control_api::recovery::database_handler")
                        .expect("recovery route remains registered")
                });
            specs.splice(
                workshop_webshop_index..workshop_webshop_index,
                control_api::carrier_secrets::http::route_specs(),
            );
            specs.splice(
                workshop_webshop_index..workshop_webshop_index,
                control_api::webshop::route_specs()[1..].iter().copied(),
            );
            specs.extend(control_api::operations::route_specs());
            specs
        }
    };
}

public_routes! {}

macro_rules! internal_routes {
    ($($path:literal => [$method:ident($handler:path) => $access:ident];)+) => {
        pub(super) fn build_internal(
            lookup: Arc<dyn InternalRouteAuthorizationLookup>,
            metrics: Arc<control_api::metrics::MetricsState>,
            internal_state: Arc<control_api::internal::InternalState>,
            internal_effects: Arc<dyn control_api::internal::InternalEffects>,
            carrier_secrets: Arc<control_api::carrier_secrets::http::CarrierHttpState>,
            release_mutation: Arc<control_api::platform::ReleaseMutationState>,
        ) -> Router<Arc<AppState>> {
            let mut router = Router::<Arc<AppState>>::new();
            $(
                router = router.route(
                    $path,
                    guarded_internal_method(
                        MethodRouter::<Arc<AppState>>::new().$method($handler),
                        lookup.clone(),
                        InternalRouteAccess::$access,
                    ),
                );
            )+
            router
                .layer(axum::Extension(internal_effects.clone()))
                .merge(
                    control_api::platform::release_publication_router::<Arc<AppState>>(release_mutation)
                        .route_layer(axum::middleware::from_fn_with_state(
                            InternalRouteAuthorization {
                                lookup: lookup.clone(),
                                access: InternalRouteAccess::ReleasePublisher,
                            },
                            enforce_internal_route_access,
                        )),
                )
                .merge(control_api::carrier_secrets::http::internal_router::<Arc<AppState>>(carrier_secrets))
                .merge(
                    control_api::internal::webshop_transactional_mail_router::<Arc<AppState>>(
                        internal_state.clone(),
                    )
                    .route_layer(axum::middleware::from_fn_with_state(
                        InternalRouteAuthorization {
                            lookup: lookup.clone(),
                            access: InternalRouteAccess::TenantBridgePath,
                        },
                        enforce_internal_route_access,
                    )),
                )
                .merge(
                    control_api::internal::mail_event_router::<Arc<AppState>>(internal_state.clone())
                        .route_layer(axum::middleware::from_fn_with_state(
                            InternalRouteAuthorization {
                                lookup: lookup.clone(),
                                access: InternalRouteAccess::MailEventGateway,
                            },
                            enforce_internal_route_access,
                        )),
                )
                .merge(
                    control_api::internal::paperless_inventory_router::<Arc<AppState>>(
                        internal_state.clone(),
                    )
                    .route_layer(axum::middleware::from_fn_with_state(
                        InternalRouteAuthorization {
                            lookup: lookup.clone(),
                            access: InternalRouteAccess::TenantBridgePath,
                        },
                        enforce_internal_route_access,
                    )),
                )
                .merge(
                    control_api::internal::product_lookup_router::<Arc<AppState>>(
                        internal_state,
                        internal_effects,
                    )
                    .route_layer(axum::middleware::from_fn_with_state(
                        InternalRouteAuthorization {
                            lookup: lookup.clone(),
                            access: InternalRouteAccess::TenantBridgePath,
                        },
                        enforce_internal_route_access,
                    )),
                )
                .merge(metrics_router(lookup, metrics))
        }

        #[cfg(test)]
        pub(crate) fn internal_specs() -> Vec<InternalRouteSpec> {
            let mut specs = vec![
                $(InternalRouteSpec {
                    path: $path,
                    method: stringify!($method),
                    handler: stringify!($handler),
                    access: InternalRouteAccess::$access,
                },)+
            ];
            specs.insert(3, InternalRouteSpec {
                path: "/internal/v1/workshops/{workshop_id}/webshop-mails",
                method: "post",
                handler: "control_api::internal::webshop_transactional_mail_handler",
                access: InternalRouteAccess::TenantBridgePath,
            });
            specs.insert(4, InternalRouteSpec {
                path: "/internal/v1/mail-events",
                method: "post",
                handler: "control_api::internal::mail_event_handler",
                access: InternalRouteAccess::MailEventGateway,
            });
            specs.insert(0, InternalRouteSpec {
                path: "/internal/v1/paperless/{workshop_id}/events",
                method: "post",
                handler: "control_api::internal::paperless_event_handler",
                access: InternalRouteAccess::TenantBridgePath,
            });
            specs.insert(1, InternalRouteSpec {
                path: "/internal/v1/workshops/{workshop_id}/inventory-captures",
                method: "post",
                handler: "control_api::internal::inventory_capture_handler",
                access: InternalRouteAccess::TenantBridgePath,
            });
            specs.insert(2, InternalRouteSpec {
                path: "/internal/v1/workshops/{workshop_id}/inventory-product-lookups",
                method: "post",
                handler: "control_api::internal::product_lookup_handler",
                access: InternalRouteAccess::TenantBridgePath,
            });
            specs.push(InternalRouteSpec {
                path: "/internal/v1/carrier-secrets/resolve",
                method: "post",
                handler: "control_api::carrier_secrets::http::resolve",
                access: InternalRouteAccess::TenantBridgeBody,
            });
            specs.push(InternalRouteSpec {
                path: "/internal/v1/application-releases",
                method: "post",
                handler: "control_api::platform::publish_release_handler",
                access: InternalRouteAccess::ReleasePublisher,
            });
            specs.extend(control_api::metrics::route_specs().map(|route| InternalRouteSpec {
                path: route.path,
                method: "get",
                handler: route.handler,
                access: InternalRouteAccess::MetricsReader,
            }));
            specs
        }
    };
}

internal_routes! {
    "/internal/v1/workshops/{workshop_id}/oidc/verify" => [post(control_api::internal::verify_odoo_id_token_handler) => TenantBridgePath];
    "/internal/v1/tenants/{workshop_id}/reconcile" => [post(control_api::internal::reconcile_tenant_handler) => InternalService];
    "/internal/v1/entitlements/{workshop_id}/ack" => [post(control_api::internal::acknowledge_entitlement_handler) => InternalService];
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::Extension;
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use control_api::workshops::RouteProtection as _;
    use control_domain::WorkshopRole;
    use tower::ServiceExt as _;

    use super::*;

    #[derive(Clone)]
    struct FakeLookup {
        principal: Principal,
        authority: Option<WorkshopRouteMembership>,
        platform_roles: Vec<String>,
        platform_failure: bool,
        platform_role_lookups: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl RouteAuthorizationLookup for FakeLookup {
        async fn verify_bearer(&self, headers: &HeaderMap) -> ApiResult<VerifiedToken> {
            if headers.contains_key(header::AUTHORIZATION) {
                Ok(VerifiedToken {
                    issuer: self.principal.issuer.clone(),
                    subject: self.principal.subject.clone(),
                    email: self.principal.email.clone(),
                    recent_strong_authentication: false,
                })
            } else {
                Err(ApiError::Unauthenticated)
            }
        }

        async fn principal(&self, headers: &HeaderMap) -> ApiResult<Principal> {
            if headers.contains_key(header::AUTHORIZATION) {
                Ok(self.principal.clone())
            } else {
                Err(ApiError::Unauthenticated)
            }
        }

        async fn membership(
            &self,
            principal_id: Uuid,
            workshop_id: Uuid,
        ) -> ApiResult<WorkshopRouteMembership> {
            self.authority
                .filter(|authority| {
                    principal_id == self.principal.user_id && authority.workshop_id() == workshop_id
                })
                .ok_or(ApiError::NotFound)
        }

        async fn platform_roles(&self, _principal: &Principal) -> ApiResult<Vec<String>> {
            self.platform_role_lookups.fetch_add(1, Ordering::SeqCst);
            if self.platform_failure {
                Err(ApiError::Internal(anyhow::anyhow!(
                    "sensitive-current-identity-failure"
                )))
            } else {
                Ok(self.platform_roles.clone())
            }
        }
    }

    struct ProbeState {
        hits: AtomicUsize,
        scope: Mutex<Option<WorkshopScope>>,
    }

    #[derive(Clone)]
    struct FakeInternalLookup {
        expected_access: InternalRouteAccess,
        expected_workshop: Option<Uuid>,
        calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl InternalRouteAuthorizationLookup for FakeInternalLookup {
        async fn authorize_internal_route(
            &self,
            access: InternalRouteAccess,
            workshop_id: Option<Uuid>,
            headers: &HeaderMap,
        ) -> ApiResult<()> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if access != self.expected_access {
                return Err(ApiError::Forbidden);
            }
            if headers.get(header::AUTHORIZATION)
                != Some(&HeaderValue::from_static("Bearer internal-test"))
            {
                return Err(ApiError::Unauthenticated);
            }
            if workshop_id != self.expected_workshop {
                return Err(ApiError::Unauthenticated);
            }
            Ok(())
        }
    }

    async fn internal_probe(
        State(hits): State<Arc<AtomicUsize>>,
        Extension(_authority): Extension<InternalRouteAuthority>,
    ) -> StatusCode {
        hits.fetch_add(1, Ordering::SeqCst);
        StatusCode::NO_CONTENT
    }

    #[derive(serde::Deserialize)]
    struct InternalProbeBody {
        value: String,
    }

    async fn internal_json_probe(
        State(hits): State<Arc<AtomicUsize>>,
        Extension(authority): Extension<InternalRouteAuthority>,
        Path(workshop_id): Path<Uuid>,
        Json(body): Json<InternalProbeBody>,
    ) -> ApiResult<StatusCode> {
        authority
            .require(InternalRouteAccess::TenantBridgePath, Some(workshop_id))
            .map_err(|_| {
                ApiError::Internal(anyhow::anyhow!("internal route authority mismatch"))
            })?;
        assert_eq!(body.value, "accepted");
        hits.fetch_add(1, Ordering::SeqCst);
        Ok(StatusCode::NO_CONTENT)
    }

    async fn internal_probe_request(
        access: InternalRouteAccess,
        expected_workshop: Option<Uuid>,
        requested_workshop: Option<Uuid>,
        authenticated: bool,
    ) -> (StatusCode, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let authorization_calls = Arc::new(AtomicUsize::new(0));
        let lookup: Arc<dyn InternalRouteAuthorizationLookup> = Arc::new(FakeInternalLookup {
            expected_access: access,
            expected_workshop,
            calls: authorization_calls.clone(),
        });
        let handler_hits = Arc::new(AtomicUsize::new(0));
        let method = guarded_internal_method(
            MethodRouter::<Arc<AtomicUsize>>::new().get(internal_probe),
            lookup.clone(),
            access,
        );
        let (route, uri) = if let Some(workshop_id) = requested_workshop {
            ("/{workshop_id}", format!("/{workshop_id}"))
        } else {
            ("/", "/".to_owned())
        };
        let app = Router::new()
            .route(route, method)
            .with_state(handler_hits.clone());
        let mut request = Request::builder().uri(uri);
        if authenticated {
            request = request.header(header::AUTHORIZATION, "Bearer internal-test");
        }
        let response = app
            .oneshot(request.body(Body::empty()).expect("internal probe request"))
            .await
            .expect("internal probe response");
        (response.status(), handler_hits, authorization_calls)
    }

    async fn workshop_probe(
        State(state): State<Arc<ProbeState>>,
        Extension(scope): Extension<WorkshopScope>,
    ) -> StatusCode {
        state.hits.fetch_add(1, Ordering::SeqCst);
        *state.scope.lock().expect("probe scope lock") = Some(scope);
        StatusCode::NO_CONTENT
    }

    fn fake_lookup(
        workshop_id: Uuid,
        role: Option<WorkshopRole>,
    ) -> (Arc<dyn RouteAuthorizationLookup>, Principal) {
        let principal = Principal {
            user_id: Uuid::new_v4(),
            issuer: "https://auth.example.test".into(),
            subject: "test-subject".into(),
            email: "member@example.test".into(),
            recent_strong_authentication: false,
        };
        let authority = role.map(|role| WorkshopRouteMembership::new(workshop_id, role, 7));
        (
            Arc::new(FakeLookup {
                principal: principal.clone(),
                authority,
                platform_roles: Vec::new(),
                platform_failure: false,
                platform_role_lookups: Arc::new(AtomicUsize::new(0)),
            }),
            principal,
        )
    }

    async fn probe_request(
        workshop_path: &str,
        permission: WorkshopPermission,
        role: Option<WorkshopRole>,
        authenticated: bool,
    ) -> (StatusCode, Arc<ProbeState>, Principal) {
        let expected_workshop = workshop_path.parse().unwrap_or_else(|_| Uuid::nil());
        probe_request_with_authority(
            workshop_path,
            expected_workshop,
            permission,
            role,
            authenticated,
        )
        .await
    }

    async fn probe_request_with_authority(
        workshop_path: &str,
        authority_workshop: Uuid,
        permission: WorkshopPermission,
        role: Option<WorkshopRole>,
        authenticated: bool,
    ) -> (StatusCode, Arc<ProbeState>, Principal) {
        let (lookup, principal) = fake_lookup(authority_workshop, role);
        let state = Arc::new(ProbeState {
            hits: AtomicUsize::new(0),
            scope: Mutex::new(None),
        });
        let method = guarded_method(
            MethodRouter::<Arc<ProbeState>>::new().get(workshop_probe),
            lookup,
            RouteAccess::Workshop(permission),
        );
        let app = Router::new()
            .route("/{id}", method)
            .with_state(state.clone());
        let mut request = Request::builder().uri(format!("/{workshop_path}"));
        if authenticated {
            request = request.header(header::AUTHORIZATION, "Bearer test");
        }
        let response = app
            .oneshot(request.body(Body::empty()).expect("probe request"))
            .await
            .expect("probe response");
        (response.status(), state, principal)
    }

    /// The workshop family is protected by `WorkshopRouteProtection`, which
    /// applies both the authorization layer and the scope bridge. The bridge
    /// answers 500 when it runs before authorization has installed the scope,
    /// so this exercises the composed order rather than `guarded_method` alone.
    async fn protected_probe(authenticated: bool) -> (StatusCode, Arc<ProbeState>) {
        let workshop_id = Uuid::new_v4();
        let (lookup, _) = fake_lookup(workshop_id, Some(WorkshopRole::Owner));
        let state = Arc::new(ProbeState {
            hits: AtomicUsize::new(0),
            scope: Mutex::new(None),
        });
        let protection = WorkshopRouteProtection { lookup };
        let access = RouteAccess::Workshop(WorkshopPermission::ViewWorkshop);
        let app = protection
            .protect(
                Router::new().route("/{id}", axum::routing::get(bridged_probe)),
                access,
            )
            .with_state(state.clone());
        let mut request = Request::builder().uri(format!("/{workshop_id}"));
        if authenticated {
            request = request.header(header::AUTHORIZATION, "Bearer test");
        }
        let response = app
            .oneshot(request.body(Body::empty()).expect("probe request"))
            .await
            .expect("probe response");
        (response.status(), state)
    }

    async fn bridged_probe(
        State(state): State<Arc<ProbeState>>,
        Extension(scope): Extension<control_api::workshops::WorkshopScope>,
    ) -> StatusCode {
        state.hits.fetch_add(1, Ordering::SeqCst);
        *state.scope.lock().expect("probe scope lock") = Some(WorkshopScope {
            workshop_id: scope.workshop_id,
            principal_id: scope.principal_id,
            role: scope.role,
            authority_epoch: scope.authority_epoch,
            permission: scope.permission,
        });
        StatusCode::NO_CONTENT
    }

    #[tokio::test]
    async fn protected_workshop_route_rejects_an_unauthenticated_request() {
        let (status, state) = protected_probe(false).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(state.hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn protected_workshop_route_bridges_authority_to_the_package_scope() {
        let (status, state) = protected_probe(true).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(state.hits.load(Ordering::SeqCst), 1);
        let scope = state.scope.lock().expect("probe scope lock");
        let scope = scope.as_ref().expect("bridged workshop scope");
        assert_eq!(scope.permission, WorkshopPermission::ViewWorkshop);
        assert_eq!(scope.authority_epoch, 7);
    }

    #[test]
    fn workshop_paths_declare_method_specific_workshop_access() {
        let routes = specs()
            .into_iter()
            .filter(|route| route.path.starts_with("/v1/workshops/{id}"))
            .collect::<Vec<_>>();
        assert!(!routes.is_empty());
        for route in routes {
            assert!(
                matches!(route.access, RouteAccess::Workshop(_)),
                "{} {} must declare workshop access",
                route.method,
                route.path
            );
            assert!(
                route.path.split('/').any(|segment| segment == "{id}"),
                "{} {} must expose the workshop id to middleware",
                route.method,
                route.path
            );
        }
    }

    #[tokio::test]
    async fn composed_current_identity_route_preserves_auth_errors_and_success() {
        let principal = Principal {
            user_id: Uuid::new_v4(),
            issuer: "https://auth.example.test".into(),
            subject: "current-identity-subject".into(),
            email: "current-identity@example.test".into(),
            recent_strong_authentication: false,
        };

        let unauthenticated_lookups = Arc::new(AtomicUsize::new(0));
        let unauthenticated: Arc<dyn RouteAuthorizationLookup> = Arc::new(FakeLookup {
            principal: principal.clone(),
            authority: None,
            platform_roles: vec!["privacy_reviewer".into()],
            platform_failure: false,
            platform_role_lookups: unauthenticated_lookups.clone(),
        });
        let response = current_identity_router::<()>(unauthenticated)
            .oneshot(
                Request::builder()
                    .uri("/v1/me")
                    .body(Body::empty())
                    .expect("unauthenticated current-identity request"),
            )
            .await
            .expect("unauthenticated current-identity response");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response.headers().get(header::WWW_AUTHENTICATE),
            Some(&HeaderValue::from_static("Bearer"))
        );
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .expect("unauthenticated response body");
        assert_eq!(body.as_ref(), br#"{"error":"unauthenticated"}"#);
        assert_eq!(unauthenticated_lookups.load(Ordering::SeqCst), 0);

        let failure_lookups = Arc::new(AtomicUsize::new(0));
        let failure: Arc<dyn RouteAuthorizationLookup> = Arc::new(FakeLookup {
            principal: principal.clone(),
            authority: None,
            platform_roles: Vec::new(),
            platform_failure: true,
            platform_role_lookups: failure_lookups.clone(),
        });
        let response = current_identity_router::<()>(failure)
            .oneshot(
                Request::builder()
                    .uri("/v1/me")
                    .header(header::AUTHORIZATION, "Bearer current-identity-test")
                    .body(Body::empty())
                    .expect("failing current-identity request"),
            )
            .await
            .expect("failing current-identity response");
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            response.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .expect("bounded failure response body");
        assert_eq!(body.as_ref(), br#"{"error":"internal"}"#);
        assert!(
            !body
                .windows("sensitive".len())
                .any(|value| value == b"sensitive")
        );
        assert_eq!(failure_lookups.load(Ordering::SeqCst), 1);

        let success_lookups = Arc::new(AtomicUsize::new(0));
        let success: Arc<dyn RouteAuthorizationLookup> = Arc::new(FakeLookup {
            principal: principal.clone(),
            authority: None,
            platform_roles: vec!["privacy_reviewer".into()],
            platform_failure: false,
            platform_role_lookups: success_lookups.clone(),
        });
        let response = current_identity_router::<()>(success)
            .oneshot(
                Request::builder()
                    .uri("/v1/me")
                    .header(header::AUTHORIZATION, "Bearer current-identity-test")
                    .body(Body::empty())
                    .expect("successful current-identity request"),
            )
            .await
            .expect("successful current-identity response");
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("successful current-identity response body");
        assert_eq!(
            serde_json::from_slice::<Value>(&body).expect("current-identity JSON"),
            json!({
                "id": principal.user_id,
                "email": principal.email,
                "subject": principal.subject,
                "is_operator": true,
                "platform_roles": ["privacy_reviewer"],
                "recent_strong_authentication": false
            })
        );
        assert_eq!(success_lookups.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn operation_retry_authentication_precedes_header_validation() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(50))
            .connect_lazy("postgresql://unused:unused@127.0.0.1:1/unused?connect_timeout=1")
            .expect("syntactically valid lazy test pool");
        let store = control_persistence::Store::from_existing_pool(pool);
        let state = Arc::new(control_api::operations::OperationState::new(
            control_persistence::api_operations::OperationPersistence::new(store.clone()),
            control_persistence::api_authentication::CurrentIdentityStore::new(store),
            HashSet::new(),
        ));
        let (lookup, _) = fake_lookup(Uuid::new_v4(), None);
        let route = format!("/v1/operations/{}/retry", Uuid::new_v4());
        let app = operation_router::<()>(lookup, state);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(&route)
                    .body(Body::empty())
                    .expect("unauthenticated retry request"),
            )
            .await
            .expect("unauthenticated retry response");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(route)
                    .header(header::AUTHORIZATION, "Bearer operation-test")
                    .body(Body::empty())
                    .expect("authenticated retry without idempotency key"),
            )
            .await
            .expect("authenticated retry response");
        assert_eq!(response.status(), StatusCode::PRECONDITION_REQUIRED);
    }

    #[tokio::test]
    async fn email_domain_workshop_authority_precedes_header_validation() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgresql://unused:unused@127.0.0.1:1/unused")
            .expect("syntactically valid lazy test pool");
        let store = control_persistence::Store::from_existing_pool(pool);
        let state = Arc::new(control_api::email_domains::EmailDomainsState::new(
            store.worker_tenant_scope(),
            "example.test".into(),
        ));
        let workshop = Uuid::new_v4();
        let (lookup, _) = fake_lookup(workshop, Some(WorkshopRole::StudioManager));
        let route = format!(
            "/v1/workshops/{workshop}/email-domains/{}/check",
            Uuid::new_v4()
        );
        let trace_calls = Arc::new(AtomicUsize::new(0));
        let counted_trace_calls = trace_calls.clone();
        let app = email_domains_router::<()>(
            lookup,
            state,
            Arc::new(move || {
                counted_trace_calls.fetch_add(1, Ordering::SeqCst);
                control_persistence::W3cTraceContext::default()
            }),
        );
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(&route)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(trace_calls.load(Ordering::SeqCst), 0);
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(route)
                    .header(header::AUTHORIZATION, "Bearer email-domain-test")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::PRECONDITION_REQUIRED);
        assert_eq!(trace_calls.load(Ordering::SeqCst), 0);

        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/v1/workshops/{workshop}/email-domains/{}/check",
                        Uuid::new_v4()
                    ))
                    .header(header::AUTHORIZATION, "Bearer email-domain-test")
                    .header("idempotency-key", "valid-key")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(trace_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn webshop_authority_and_idempotency_precede_if_match_and_trace() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgresql://unused:unused@127.0.0.1:1/unused")
            .unwrap();
        let store = control_persistence::Store::from_existing_pool(pool);
        let state = Arc::new(control_api::webshop::WebshopState::new(
            control_persistence::api_webshop::WebshopPersistence::new(store.worker_tenant_scope()),
            "https".into(),
            false,
            None,
        ));
        let workshop = Uuid::new_v4();
        let (lookup, _) = fake_lookup(workshop, Some(WorkshopRole::StudioManager));
        let trace_calls = Arc::new(AtomicUsize::new(0));
        let counted = trace_calls.clone();
        let app = webshop_router::<()>(
            lookup,
            state,
            Arc::new(move || {
                counted.fetch_add(1, Ordering::SeqCst);
                control_persistence::W3cTraceContext::default()
            }),
        );
        let route = format!("/v1/workshops/{workshop}/webshop/onboarding/refresh");
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(&route)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(trace_calls.load(Ordering::SeqCst), 0);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(&route)
                    .header(header::AUTHORIZATION, "Bearer webshop-test")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::PRECONDITION_REQUIRED);
        assert_eq!(trace_calls.load(Ordering::SeqCst), 0);

        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(route)
                    .header(header::AUTHORIZATION, "Bearer webshop-test")
                    .header("idempotency-key", "request-1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::PRECONDITION_REQUIRED);
        assert_eq!(trace_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn platform_paths_declare_method_specific_platform_access() {
        let routes = specs()
            .into_iter()
            .filter(|route| route.path.starts_with("/v1/platform/"))
            .collect::<Vec<_>>();
        assert!(!routes.is_empty());
        for route in routes {
            assert!(
                matches!(route.access, RouteAccess::Platform(_)),
                "{} {} must declare platform access",
                route.method,
                route.path
            );
        }
    }

    #[test]
    fn bootstrap_identity_routes_verify_bearers_before_local_identity_exists() {
        for path in ["/v1/identity/link", "/v1/invitations/accept"] {
            let route = specs()
                .into_iter()
                .find(|route| route.path == path)
                .unwrap_or_else(|| panic!("missing identity bootstrap route {path}"));
            assert_eq!(route.access, RouteAccess::VerifiedBearer);
        }
    }

    #[test]
    fn platform_permission_role_matrix_is_explicit() {
        let roles = |values: &[&str]| {
            values
                .iter()
                .map(|value| (*value).to_owned())
                .collect::<Vec<_>>()
        };
        assert!(PlatformPermission::ViewPlatform.allows(&roles(&["audit_reader"])));
        assert!(!PlatformPermission::ViewPlatform.allows(&[]));
        assert!(PlatformPermission::AdministerPlatform.allows(&roles(&["technical_admin"])));
        assert!(!PlatformPermission::AdministerPlatform.allows(&roles(&["release_operator"])));
        assert!(PlatformPermission::OperateFleet.allows(&roles(&["release_operator"])));
        assert!(PlatformPermission::RunRetention.allows(&roles(&["privacy_reviewer"])));
        assert!(PlatformPermission::AssessIncident.allows(&roles(&["security_responder"])));
        assert!(PlatformPermission::AssessIncident.allows(&roles(&["privacy_reviewer"])));
    }

    #[test]
    fn route_registry_has_one_policy_per_method() {
        let mut operations = HashSet::new();
        for route in specs() {
            assert!(
                operations.insert((route.method, route.path)),
                "duplicate policy for {} {}",
                route.method,
                route.path
            );
        }
    }

    #[test]
    fn workshop_integrations_route_uses_canonical_handler_and_view_authority() {
        let route = specs()
            .into_iter()
            .find(|route| route.method == "get" && route.path == "/v1/workshops/{id}/integrations")
            .expect("workshop integrations route");
        assert_eq!(route.handler, "workshops::integrations");
        assert_eq!(
            route.access,
            RouteAccess::Workshop(WorkshopPermission::ViewWorkshop)
        );
    }

    #[test]
    fn workshop_modules_route_uses_canonical_handler_and_view_authority() {
        let route = specs()
            .into_iter()
            .find(|route| route.method == "get" && route.path == "/v1/workshops/{id}/modules")
            .expect("workshop modules route");
        assert_eq!(route.handler, "workshops::modules");
        assert_eq!(
            route.access,
            RouteAccess::Workshop(WorkshopPermission::ViewWorkshop)
        );
    }

    #[test]
    fn workshop_module_enable_route_uses_canonical_handler_and_manage_authority() {
        let route = specs()
            .into_iter()
            .find(|route| {
                route.method == "post"
                    && route.path == "/v1/workshops/{id}/modules/{module_key}/enable"
            })
            .expect("workshop module-enable route");
        assert_eq!(route.handler, "workshops::enable_module");
        assert_eq!(
            route.access,
            RouteAccess::Workshop(WorkshopPermission::ManageModules)
        );
    }

    #[test]
    fn operation_detail_route_uses_canonical_handler_and_authenticated_access() {
        let route = specs()
            .into_iter()
            .find(|route| route.method == "get" && route.path == "/v1/operations/{id}")
            .expect("operation detail route");
        assert_eq!(route.handler, "operations::operation");
        assert_eq!(route.access, RouteAccess::Authenticated);
    }

    #[test]
    fn identity_link_route_uses_canonical_handler_and_verified_bearer_access() {
        let route = specs()
            .into_iter()
            .find(|route| route.path == "/v1/identity/link" && route.method == "post")
            .expect("identity-link route");
        assert_eq!(route.handler, "identity::link_identity");
        assert_eq!(route.access, RouteAccess::VerifiedBearer);
    }

    #[test]
    fn checked_in_security_inventory_matches_the_route_registries() {
        let mut actual = String::from("family\tmethod\tpath\taccess\thandler\n");
        for route in specs() {
            actual.push_str(&format!(
                "public\t{}\t{}\t{:?}\t{}\n",
                route.method.to_ascii_uppercase(),
                route.path,
                route.access,
                route.handler
            ));
        }
        for route in internal_specs() {
            actual.push_str(&format!(
                "internal\t{}\t{}\t{:?}\t{}\n",
                route.method.to_ascii_uppercase(),
                route.path,
                route.access,
                route.handler
            ));
        }
        assert_eq!(
            actual,
            include_str!("../../docs/control-plane-route-security-inventory.tsv"),
            "regenerate the checked-in route security inventory"
        );
    }

    #[test]
    fn internal_route_registry_is_complete_and_explicit() {
        let expected = HashSet::from([
            ("post", "/internal/v1/paperless/{workshop_id}/events"),
            (
                "post",
                "/internal/v1/workshops/{workshop_id}/inventory-captures",
            ),
            (
                "post",
                "/internal/v1/workshops/{workshop_id}/inventory-product-lookups",
            ),
            ("post", "/internal/v1/workshops/{workshop_id}/webshop-mails"),
            ("post", "/internal/v1/workshops/{workshop_id}/oidc/verify"),
            ("post", "/internal/v1/mail-events"),
            ("post", "/internal/v1/tenants/{workshop_id}/reconcile"),
            ("post", "/internal/v1/entitlements/{workshop_id}/ack"),
            ("post", "/internal/v1/carrier-secrets/resolve"),
            ("post", "/internal/v1/application-releases"),
            ("get", "/internal/metrics"),
            ("get", "/internal/metrics/live"),
        ]);
        let specs = internal_specs();
        let actual = specs
            .iter()
            .map(|route| (route.method, route.path))
            .collect::<HashSet<_>>();
        assert_eq!(actual, expected);
        assert_eq!(specs.len(), actual.len(), "duplicate internal route policy");
    }

    #[test]
    fn internal_route_credential_domains_and_body_exception_are_explicit() {
        let specs = internal_specs();
        let publication = specs
            .iter()
            .find(|route| route.path == "/internal/v1/application-releases")
            .expect("release publication route is registered");
        assert_eq!(publication.method, "post");
        assert_eq!(publication.access, InternalRouteAccess::ReleasePublisher);
        for route in &specs {
            assert!(route.path.starts_with("/internal/"));
            if route.access == InternalRouteAccess::TenantBridgePath {
                assert!(
                    route.path.split('/').any(|part| part == "{workshop_id}"),
                    "{} {} must expose workshop_id to its guard",
                    route.method,
                    route.path
                );
            }
        }
        let body_scoped = specs
            .iter()
            .filter(|route| route.access == InternalRouteAccess::TenantBridgeBody)
            .collect::<Vec<_>>();
        assert_eq!(body_scoped.len(), 1);
        assert_eq!(body_scoped[0].path, "/internal/v1/carrier-secrets/resolve");
    }

    #[tokio::test]
    async fn every_guardable_internal_credential_domain_rejects_before_the_handler() {
        let workshop = Uuid::new_v4();
        let accesses = internal_specs()
            .into_iter()
            .filter_map(|route| {
                (route.access != InternalRouteAccess::TenantBridgeBody).then_some(route.access)
            })
            .collect::<HashSet<_>>();
        assert_eq!(accesses.len(), 5);

        for access in accesses {
            let scoped = (access == InternalRouteAccess::TenantBridgePath).then_some(workshop);
            let (status, hits, calls) = internal_probe_request(access, scoped, scoped, false).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{access:?}");
            assert_eq!(hits.load(Ordering::SeqCst), 0, "{access:?}");
            assert_eq!(calls.load(Ordering::SeqCst), 1, "{access:?}");

            let (status, hits, calls) = internal_probe_request(access, scoped, scoped, true).await;
            assert_eq!(status, StatusCode::NO_CONTENT, "{access:?}");
            assert_eq!(hits.load(Ordering::SeqCst), 1, "{access:?}");
            assert_eq!(calls.load(Ordering::SeqCst), 1, "{access:?}");
        }
    }

    #[tokio::test]
    async fn tenant_bridge_guard_rejects_a_token_bound_to_another_workshop() {
        let expected = Uuid::new_v4();
        let requested = Uuid::new_v4();
        let (status, hits, calls) = internal_probe_request(
            InternalRouteAccess::TenantBridgePath,
            Some(expected),
            Some(requested),
            true,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn internal_route_rejects_malformed_json_only_after_authorization() {
        let workshop = Uuid::new_v4();
        let calls = Arc::new(AtomicUsize::new(0));
        let lookup: Arc<dyn InternalRouteAuthorizationLookup> = Arc::new(FakeInternalLookup {
            expected_access: InternalRouteAccess::TenantBridgePath,
            expected_workshop: Some(workshop),
            calls: calls.clone(),
        });
        let hits = Arc::new(AtomicUsize::new(0));
        let method = guarded_internal_method(
            MethodRouter::<Arc<AtomicUsize>>::new().post(internal_json_probe),
            lookup,
            InternalRouteAccess::TenantBridgePath,
        );
        let app = Router::new()
            .route("/{workshop_id}", method)
            .with_state(hits.clone());

        let unauthenticated = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/{workshop}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{"))
                    .expect("unauthenticated malformed request"),
            )
            .await
            .expect("unauthenticated malformed response");
        assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            unauthenticated.headers().get(header::WWW_AUTHENTICATE),
            Some(&HeaderValue::from_static("Bearer"))
        );
        assert_eq!(
            unauthenticated.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );
        let body = axum::body::to_bytes(unauthenticated.into_body(), 1024)
            .await
            .expect("unauthenticated body");
        assert_eq!(body.as_ref(), br#"{"error":"unauthenticated"}"#);
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let malformed = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/{workshop}"))
                    .header(header::AUTHORIZATION, "Bearer internal-test")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{"))
                    .expect("authorized malformed request"),
            )
            .await
            .expect("authorized malformed response");
        assert_eq!(malformed.status(), StatusCode::BAD_REQUEST);
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        let accepted = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/{workshop}"))
                    .header(header::AUTHORIZATION, "Bearer internal-test")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"value":"accepted"}"#))
                    .expect("authorized request"),
            )
            .await
            .expect("authorized response");
        assert_eq!(accepted.status(), StatusCode::NO_CONTENT);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn workshop_route_permission_declarations_have_an_executable_role_matrix() {
        let workshop = Uuid::new_v4();
        let routes = specs()
            .into_iter()
            .filter_map(|route| match route.access {
                RouteAccess::Workshop(permission) => Some((route, permission)),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert!(!routes.is_empty());

        for (route, permission) in routes {
            let (minimum, insufficient) = match permission {
                WorkshopPermission::ViewWorkshop => (WorkshopRole::Viewer, None),
                WorkshopPermission::ManageMembers | WorkshopPermission::ManageModules => {
                    (WorkshopRole::StudioManager, Some(WorkshopRole::Viewer))
                }
                WorkshopPermission::ManageDatabase | WorkshopPermission::TransferOwnership => {
                    (WorkshopRole::Owner, Some(WorkshopRole::StudioManager))
                }
            };

            let (status, state, _) =
                probe_request(&workshop.to_string(), permission, Some(minimum), false).await;
            assert_eq!(
                status,
                StatusCode::UNAUTHORIZED,
                "{} {}",
                route.method,
                route.path
            );
            assert_eq!(state.hits.load(Ordering::SeqCst), 0);

            let (status, state, _) =
                probe_request(&workshop.to_string(), permission, None, true).await;
            assert_eq!(
                status,
                StatusCode::NOT_FOUND,
                "{} {}",
                route.method,
                route.path
            );
            assert_eq!(state.hits.load(Ordering::SeqCst), 0);

            let (status, state, _) = probe_request_with_authority(
                &workshop.to_string(),
                Uuid::new_v4(),
                permission,
                Some(minimum),
                true,
            )
            .await;
            assert_eq!(
                status,
                StatusCode::NOT_FOUND,
                "{} {} accepted authority for another workshop",
                route.method,
                route.path
            );
            assert_eq!(state.hits.load(Ordering::SeqCst), 0);

            if let Some(insufficient) = insufficient {
                let (status, state, _) =
                    probe_request(&workshop.to_string(), permission, Some(insufficient), true)
                        .await;
                assert_eq!(
                    status,
                    StatusCode::FORBIDDEN,
                    "{} {}",
                    route.method,
                    route.path
                );
                assert_eq!(state.hits.load(Ordering::SeqCst), 0);
            }

            let (status, state, _) =
                probe_request(&workshop.to_string(), permission, Some(minimum), true).await;
            assert_eq!(
                status,
                StatusCode::NO_CONTENT,
                "{} {}",
                route.method,
                route.path
            );
            assert_eq!(state.hits.load(Ordering::SeqCst), 1);
        }
    }

    fn concrete_route_path(path: &str, workshop: Uuid) -> String {
        let child = Uuid::new_v4().to_string();
        path.replace("{id}", &workshop.to_string())
            .replace("{user_id}", &child)
            .replace("{secret_id}", &child)
            .replace("{domain_id}", &child)
            .replace("{recovery_id}", &child)
            .replace("{module_key}", "webshop")
    }

    async fn actual_route_status(
        route: PublicRouteSpec,
        lookup: Arc<dyn RouteAuthorizationLookup>,
        state: Arc<AppState>,
        workshop: Uuid,
        authenticated: bool,
    ) -> StatusCode {
        let identity_link = crate::api::identity_link_state(&state);
        let operations = crate::api::operation_state(&state);
        let email_domains = crate::api::email_domains_state(&state);
        let domains = crate::api::domains_state(&state);
        let webshop = crate::api::webshop_state(&state);
        let platform_read = crate::api::platform_read_state(&state);
        let platform_mutation = crate::api::platform_mutation_state(&state);
        let platform_privacy_mutation = crate::api::platform_privacy_mutation_state(&state);
        let app = build(
            lookup,
            identity_link,
            operations,
            crate::api::workshop_state(&state),
            crate::api::workshop_origins(&state),
            email_domains,
            crate::api::smtp_state(&state),
            crate::api::recovery_state(&state),
            crate::api::carrier_secrets_state(&state),
            domains,
            webshop,
            platform_read,
            platform_mutation,
            platform_privacy_mutation,
            crate::api::platform_release_mutation_state(&state),
        )
        .with_state(state);
        let method = Method::from_bytes(route.method.to_ascii_uppercase().as_bytes())
            .expect("registry method");
        let mut request = Request::builder()
            .method(method)
            .uri(concrete_route_path(route.path, workshop));
        if authenticated {
            request = request.header(header::AUTHORIZATION, "Bearer route-matrix-test");
        }
        app.oneshot(request.body(Body::empty()).expect("route matrix request"))
            .await
            .expect("route matrix response")
            .status()
    }

    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
    async fn actual_platform_routes_supply_bridge_state() {
        let database_url = std::env::var("CONTROL_TEST_DATABASE_URL")
            .expect("CONTROL_TEST_DATABASE_URL for composed platform routes");
        let state = Arc::new(
            AppState::for_route_test(&database_url)
                .await
                .expect("platform route application state"),
        );
        let principal = Principal {
            user_id: Uuid::new_v4(),
            issuer: "https://identity.example.test".into(),
            subject: "platform-route-regression".into(),
            email: format!("platform-route-{}@example.test", Uuid::new_v4()),
            recent_strong_authentication: true,
        };
        sqlx::query("insert into control.users(id,email) values($1,$2)")
            .bind(principal.user_id)
            .bind(&principal.email)
            .execute(state.store.pool())
            .await
            .expect("platform operator fixture");
        sqlx::query("insert into control.platform_role_assignments(id,user_id,role,granted_by,grant_reason_code) values($1,$2,'technical_admin',$2,'test')")
            .bind(Uuid::new_v4())
            .bind(principal.user_id)
            .execute(state.store.pool())
            .await
            .expect("durable platform authority fixture");
        let release_id = format!(
            "odoo-2026.09.14-{}",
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
        .bind(format!(
            "sha256:{}",
            Uuid::new_v4().simple().to_string().repeat(2)
        ))
        .bind(vec![7_u8; 32])
        .execute(state.store.pool())
        .await
        .expect("release fixture");
        let lookup: Arc<dyn RouteAuthorizationLookup> = Arc::new(FakeLookup {
            principal: principal.clone(),
            authority: None,
            platform_roles: vec!["technical_admin".into()],
            platform_failure: false,
            platform_role_lookups: Arc::new(AtomicUsize::new(0)),
        });
        // Exercise the production composition: the authority middleware wraps the
        // package routers, whose handler extensions are installed further inside.
        let app = build(
            lookup,
            crate::api::identity_link_state(&state),
            crate::api::operation_state(&state),
            crate::api::workshop_state(&state),
            crate::api::workshop_origins(&state),
            crate::api::email_domains_state(&state),
            crate::api::smtp_state(&state),
            crate::api::recovery_state(&state),
            crate::api::carrier_secrets_state(&state),
            crate::api::domains_state(&state),
            crate::api::webshop_state(&state),
            crate::api::platform_read_state(&state),
            crate::api::platform_mutation_state(&state),
            crate::api::platform_privacy_mutation_state(&state),
            crate::api::platform_release_mutation_state(&state),
        )
        .with_state(state.clone());
        let release_path = format!("/v1/platform/releases/{release_id}");
        let preflight_path = format!("{release_path}/preflight");
        let reconcile_path = format!("/v1/platform/workshops/{}/reconcile", Uuid::new_v4());
        for (method, path, body, expected) in [
            (Method::GET, "/v1/platform/releases", "", StatusCode::OK),
            (
                Method::GET,
                "/v1/platform/release-builds",
                "",
                StatusCode::OK,
            ),
            (
                Method::GET,
                "/v1/platform/local-release-builds",
                "",
                StatusCode::OK,
            ),
            (Method::GET, release_path.as_str(), "", StatusCode::OK),
            (Method::GET, "/v1/platform/roles", "", StatusCode::OK),
            (Method::GET, "/v1/platform/privacy", "", StatusCode::OK),
            (
                Method::POST,
                preflight_path.as_str(),
                "",
                StatusCode::PRECONDITION_REQUIRED,
            ),
            (
                Method::POST,
                reconcile_path.as_str(),
                "",
                StatusCode::PRECONDITION_REQUIRED,
            ),
            (
                Method::POST,
                "/v1/platform/privacy/retention-runs",
                r#"{"policy_version":1,"dry_run":true}"#,
                StatusCode::PRECONDITION_REQUIRED,
            ),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method.clone())
                        .uri(path)
                        .header(header::AUTHORIZATION, "Bearer platform-route-test")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(body))
                        .expect("platform route request"),
                )
                .await
                .expect("platform route response");
            let status = response.status();
            let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
                .await
                .expect("platform response body");
            assert_eq!(
                status,
                expected,
                "{method} {path}: {}",
                String::from_utf8_lossy(&body)
            );
            let json: serde_json::Value =
                serde_json::from_slice(&body).expect("platform handler returns structured JSON");
            if method == Method::GET && path == release_path {
                assert_eq!(json["id"], release_id);
            }
            if status == StatusCode::PRECONDITION_REQUIRED {
                assert!(String::from_utf8_lossy(&body).contains("Idempotency-Key is required"));
            }
        }

        // The database requires one technical administrator at all times, so another
        // user holds that role while the principal is reduced to viewer authority.
        let keeper = Uuid::new_v4();
        sqlx::query("insert into control.users(id,email) values($1,$2)")
            .bind(keeper)
            .bind(format!("platform-keeper-{}@example.test", keeper.simple()))
            .execute(state.store.pool())
            .await
            .expect("second technical administrator user");
        sqlx::query("insert into control.platform_role_assignments(id,user_id,role,granted_by,grant_reason_code) values($1,$2,'technical_admin',$2,'test')")
            .bind(Uuid::new_v4())
            .bind(keeper)
            .execute(state.store.pool())
            .await
            .expect("second technical administrator");
        // Viewer authority can inspect both build sources but cannot enqueue a build.
        sqlx::query("delete from control.platform_role_assignments where user_id=$1")
            .bind(principal.user_id)
            .execute(state.store.pool())
            .await
            .expect("remove operator grant");
        sqlx::query("insert into control.platform_role_assignments(id,user_id,role,granted_by,grant_reason_code) values($1,$2,'auditor',$2,'test')")
            .bind(Uuid::new_v4()).bind(principal.user_id).execute(state.store.pool()).await.expect("grant viewer role");
        for path in [
            "/v1/platform/release-builds",
            "/v1/platform/local-release-builds",
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(path)
                        .header(header::AUTHORIZATION, "Bearer platform-route-test")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "viewer reads {path}");
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(path)
                        .header(header::AUTHORIZATION, "Bearer platform-route-test")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(format!(
                            r#"{{"request_id":"{}"}}"#,
                            Uuid::new_v4()
                        )))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::FORBIDDEN,
                "viewer cannot enqueue {path}"
            );
        }

        // A cached outer guard grant must not replace the durable revalidation
        // performed by each bridge.
        sqlx::query("delete from control.platform_role_assignments where user_id=$1")
            .bind(principal.user_id)
            .execute(state.store.pool())
            .await
            .expect("revoke durable platform authority");
        for (method, path) in [
            (Method::GET, release_path.as_str()),
            (Method::GET, "/v1/platform/release-builds"),
            (Method::GET, "/v1/platform/local-release-builds"),
            (Method::GET, "/v1/platform/roles"),
            (Method::POST, preflight_path.as_str()),
            (Method::POST, "/v1/platform/privacy/retention-runs"),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(path)
                        .header(header::AUTHORIZATION, "Bearer platform-route-test")
                        .body(Body::empty())
                        .expect("revoked platform request"),
                )
                .await
                .expect("revoked platform response");
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path}");
        }
    }

    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
    async fn actual_workshop_routes_reject_before_handler_database_or_external_effects() {
        let database_url = std::env::var("CONTROL_TEST_DATABASE_URL")
            .expect("CONTROL_TEST_DATABASE_URL for handler-level route matrix");
        let state = Arc::new(
            AppState::for_route_test(&database_url)
                .await
                .expect("route matrix application state"),
        );
        let operation_count_before: i64 =
            sqlx::query_scalar("select count(*) from control.operations")
                .fetch_one(state.store.pool())
                .await
                .expect("operation count before denied requests");
        let workshop = Uuid::new_v4();
        let routes = specs()
            .into_iter()
            .filter_map(|route| match route.access {
                RouteAccess::Workshop(permission) => Some((route, permission)),
                _ => None,
            })
            .collect::<Vec<_>>();

        for (route, permission) in routes {
            let minimum = match permission {
                WorkshopPermission::ViewWorkshop => WorkshopRole::Viewer,
                WorkshopPermission::ManageMembers | WorkshopPermission::ManageModules => {
                    WorkshopRole::StudioManager
                }
                WorkshopPermission::ManageDatabase | WorkshopPermission::TransferOwnership => {
                    WorkshopRole::Owner
                }
            };
            let (authorized, _) = fake_lookup(workshop, Some(minimum));
            assert_eq!(
                actual_route_status(route, authorized, state.clone(), workshop, false).await,
                StatusCode::UNAUTHORIZED,
                "{} {} entered its real handler without authentication",
                route.method,
                route.path
            );

            let (non_member, _) = fake_lookup(workshop, None);
            assert_eq!(
                actual_route_status(route, non_member, state.clone(), workshop, true).await,
                StatusCode::NOT_FOUND,
                "{} {} entered its real handler for a non-member",
                route.method,
                route.path
            );

            let (other_workshop, _) = fake_lookup(Uuid::new_v4(), Some(minimum));
            assert_eq!(
                actual_route_status(route, other_workshop, state.clone(), workshop, true).await,
                StatusCode::NOT_FOUND,
                "{} {} accepted authority for another workshop",
                route.method,
                route.path
            );

            let insufficient = match permission {
                WorkshopPermission::ViewWorkshop => None,
                WorkshopPermission::ManageMembers | WorkshopPermission::ManageModules => {
                    Some(WorkshopRole::Viewer)
                }
                WorkshopPermission::ManageDatabase | WorkshopPermission::TransferOwnership => {
                    Some(WorkshopRole::StudioManager)
                }
            };
            if let Some(insufficient) = insufficient {
                let (lookup, _) = fake_lookup(workshop, Some(insufficient));
                assert_eq!(
                    actual_route_status(route, lookup, state.clone(), workshop, true).await,
                    StatusCode::FORBIDDEN,
                    "{} {} entered its real handler with insufficient authority",
                    route.method,
                    route.path
                );
            }
        }

        let other_workshop = Uuid::new_v4();
        let actor = Uuid::new_v4();
        let other_member = Uuid::new_v4();
        let fixture_owner = Uuid::new_v4();
        for (user, label) in [
            (actor, "actor"),
            (other_member, "other-member"),
            (fixture_owner, "owner"),
        ] {
            sqlx::query("insert into control.users(id,email) values($1,$2)")
                .bind(user)
                .bind(format!("{label}-{}@example.test", user.simple()))
                .execute(state.store.pool())
                .await
                .expect("route matrix user fixture");
        }
        for (id, label) in [(workshop, "authorized"), (other_workshop, "other")] {
            sqlx::query("insert into control.workshops(id,slug,display_name,time_zone) values($1,$2,$3,'Europe/Paris')")
                .bind(id)
                .bind(format!("route-matrix-{}", id.simple()))
                .bind(label)
                .execute(state.store.pool())
                .await
                .expect("route matrix workshop fixture");
        }
        for id in [workshop, other_workshop] {
            sqlx::query(
                "insert into control.memberships(workshop_id,user_id,role) values($1,$2,'owner')",
            )
            .bind(id)
            .bind(fixture_owner)
            .execute(state.store.pool())
            .await
            .expect("route matrix owner fixture");
        }
        sqlx::query("insert into control.memberships(workshop_id,user_id,role,authority_epoch) values($1,$2,'studio_manager',7)")
            .bind(workshop)
            .bind(actor)
            .execute(state.store.pool())
            .await
            .expect("authorized membership fixture");
        sqlx::query("insert into control.memberships(workshop_id,user_id,role) values($1,$2,'studio_manager')")
            .bind(other_workshop)
            .bind(other_member)
            .execute(state.store.pool())
            .await
            .expect("other-workshop child fixture");
        let command_count_before: i64 = sqlx::query_scalar("select count(*) from control.commands")
            .fetch_one(state.store.pool())
            .await
            .expect("command count before cross-workshop requests");
        let (lookup, _) = fake_lookup(workshop, Some(WorkshopRole::StudioManager));
        let member_path = format!("/v1/workshops/{workshop}/members/{other_member}");
        let response = build(
            lookup.clone(),
            crate::api::identity_link_state(&state),
            crate::api::operation_state(&state),
            crate::api::workshop_state(&state),
            crate::api::workshop_origins(&state),
            crate::api::email_domains_state(&state),
            crate::api::smtp_state(&state),
            crate::api::recovery_state(&state),
            crate::api::carrier_secrets_state(&state),
            crate::api::domains_state(&state),
            crate::api::webshop_state(&state),
            crate::api::platform_read_state(&state),
            crate::api::platform_mutation_state(&state),
            crate::api::platform_privacy_mutation_state(&state),
            crate::api::platform_release_mutation_state(&state),
        )
        .with_state(state.clone())
        .oneshot(
            Request::builder()
                .uri(&member_path)
                .header(header::AUTHORIZATION, "Bearer route-matrix-test")
                .body(Body::empty())
                .expect("cross-workshop member read"),
        )
        .await
        .expect("cross-workshop member read response");
        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        let response = build(
            lookup,
            crate::api::identity_link_state(&state),
            crate::api::operation_state(&state),
            crate::api::workshop_state(&state),
            crate::api::workshop_origins(&state),
            crate::api::email_domains_state(&state),
            crate::api::smtp_state(&state),
            crate::api::recovery_state(&state),
            crate::api::carrier_secrets_state(&state),
            crate::api::domains_state(&state),
            crate::api::webshop_state(&state),
            crate::api::platform_read_state(&state),
            crate::api::platform_mutation_state(&state),
            crate::api::platform_privacy_mutation_state(&state),
            crate::api::platform_release_mutation_state(&state),
        )
        .with_state(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(&member_path)
                .header(header::AUTHORIZATION, "Bearer route-matrix-test")
                .header(header::CONTENT_TYPE, "application/json")
                .header("idempotency-key", Uuid::new_v4().to_string())
                .header(
                    header::IF_MATCH,
                    format!("\"member-{workshop}-{other_member}-v1\""),
                )
                .body(Body::from(r#"{"role":"viewer"}"#))
                .expect("cross-workshop member mutation"),
        )
        .await
        .expect("cross-workshop member mutation response");
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let other_role: String = sqlx::query_scalar(
            "select role from control.memberships where workshop_id=$1 and user_id=$2",
        )
        .bind(other_workshop)
        .bind(other_member)
        .fetch_one(state.store.pool())
        .await
        .expect("other-workshop membership after rejected mutation");
        assert_eq!(other_role, "studio_manager");
        let command_count_after: i64 = sqlx::query_scalar("select count(*) from control.commands")
            .fetch_one(state.store.pool())
            .await
            .expect("command count after cross-workshop requests");
        assert_eq!(command_count_after, command_count_before);

        let operation_count_after: i64 =
            sqlx::query_scalar("select count(*) from control.operations")
                .fetch_one(state.store.pool())
                .await
                .expect("operation count after denied requests");
        assert_eq!(
            operation_count_after, operation_count_before,
            "rejected production routes admitted a durable operation"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires a disposable CONTROL_TEST_DATABASE_URL"]
    async fn actual_http_admission_continues_into_the_durable_worker_trace() {
        use opentelemetry::trace::{TraceContextExt as _, TracerProvider as _};
        use tracing_opentelemetry::OpenTelemetrySpanExt as _;
        use tracing_subscriber::layer::SubscriberExt as _;

        let _subscriber_guard = crate::test_tracing::subscriber_guard();
        opentelemetry::global::set_text_map_propagator(
            opentelemetry_sdk::propagation::TraceContextPropagator::new(),
        );
        let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder().build();
        let subscriber = tracing_subscriber::registry().with(
            tracing_opentelemetry::layer().with_tracer(provider.tracer("http-worker-trace-test")),
        );
        let _subscriber = tracing::subscriber::set_default(subscriber);
        crate::test_tracing::refresh_interest_cache();

        let inbound_trace_parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let expected_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";

        let database_url = std::env::var("CONTROL_TEST_DATABASE_URL")
            .expect("CONTROL_TEST_DATABASE_URL for HTTP-to-worker trace test");
        let state = Arc::new(
            AppState::for_route_test(&database_url)
                .await
                .expect("trace test application state"),
        );
        let principal = Principal {
            user_id: Uuid::new_v4(),
            issuer: "https://identity.example.test".into(),
            subject: format!("trace-user-{}", Uuid::new_v4()),
            email: format!("trace-{}@example.test", Uuid::new_v4().simple()),
            recent_strong_authentication: true,
        };
        sqlx::query("insert into control.users(id,email) values($1,$2)")
            .bind(principal.user_id)
            .bind(&principal.email)
            .execute(state.store.pool())
            .await
            .expect("trace test principal");
        // Workshop creation requires a deployed (active) application release.
        let release_id = format!("odoo-2026.09.14-{}", Uuid::new_v4().simple());
        sqlx::query("insert into control.application_releases(id,source_commit,odoo_version,odoo_subject_digest,extension_subject_digest,odoo_runtime,extension_bundle,pair_qualifications,manifest_digest,addon_versions,compatibility,bridge_contract,schema_epoch,change_class,required_postconditions,manifest,signature_bundle_ref,extension_signature_ref,sbom_ref,published_at,publication_idempotency_key,publication_request_digest,status,version) values($1,repeat('a',40),'19.0',$2,$2,'{}','{}','[{}]',$2,'{}','{}','mb_control/v1',1,'A','[]','{}','oci://signature','oci://extension-signature','oci://sbom',now(),$1,$3,'active',1)")
            .bind(&release_id)
            .bind(format!("sha256:{}", Uuid::new_v4().simple().to_string().repeat(2)))
            .bind(vec![7_u8; 32])
            .execute(state.store.pool())
            .await
            .expect("active release fixture");
        let lookup: Arc<dyn RouteAuthorizationLookup> = Arc::new(FakeLookup {
            principal: principal.clone(),
            authority: None,
            platform_roles: Vec::new(),
            platform_failure: false,
            platform_role_lookups: Arc::new(AtomicUsize::new(0)),
        });
        let slug = format!("trace-{}", Uuid::new_v4().simple());
        let request = Request::builder()
            .method(Method::POST)
            .uri("/v1/workshops")
            .header(header::AUTHORIZATION, "Bearer trace-test")
            .header(header::CONTENT_TYPE, "application/json")
            .header("idempotency-key", Uuid::new_v4().to_string())
            .header("traceparent", inbound_trace_parent)
            .header("tracestate", "vendor=value")
            .body(Body::from(
                json!({
                    "slug": slug,
                    "display_name": "Trace integration workshop",
                    "country_code": "FR",
                    "time_zone": "Europe/Paris"
                })
                .to_string(),
            ))
            .expect("trace integration request");
        let response = crate::api::app_with_route_lookup(state.clone(), lookup)
            .oneshot(request)
            .await
            .expect("trace integration response");
        assert_eq!(response.status(), StatusCode::ACCEPTED);

        let persisted = sqlx::query_as::<_, (Option<String>, Option<String>)>(
            "select trace_parent,trace_state from control.operations
             where requested_by=$1 and kind='tenant.provision' order by created_at desc limit 1",
        )
        .bind(principal.user_id)
        .fetch_one(state.store.pool())
        .await
        .expect("persisted HTTP trace context");
        let worker_span = tracing::info_span!("durable_operation_integration");
        assert_eq!(
            crate::telemetry::attach_durable_trace_parent(
                &worker_span,
                persisted.0.as_deref(),
                persisted.1.as_deref(),
            ),
            Ok(true)
        );
        let worker_context = worker_span.context();
        assert_eq!(
            worker_context.span().span_context().trace_id().to_string(),
            expected_trace_id
        );

        drop(_subscriber);
        provider.shutdown().unwrap();
    }

    #[tokio::test]
    async fn workshop_guard_rejects_before_the_handler_and_inserts_validated_scope() {
        let workshop = Uuid::new_v4();
        let (status, state, _) = probe_request(
            &workshop.to_string(),
            WorkshopPermission::ViewWorkshop,
            Some(WorkshopRole::Viewer),
            false,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(state.hits.load(Ordering::SeqCst), 0);

        let (status, state, _) = probe_request(
            &workshop.to_string(),
            WorkshopPermission::ViewWorkshop,
            None,
            true,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(state.hits.load(Ordering::SeqCst), 0);

        let (status, state, _) = probe_request(
            &workshop.to_string(),
            WorkshopPermission::ManageMembers,
            Some(WorkshopRole::Viewer),
            true,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(state.hits.load(Ordering::SeqCst), 0);

        let (status, state, principal) = probe_request(
            &workshop.to_string(),
            WorkshopPermission::ManageMembers,
            Some(WorkshopRole::StudioManager),
            true,
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(state.hits.load(Ordering::SeqCst), 1);
        let scope = state
            .scope
            .lock()
            .expect("probe scope lock")
            .clone()
            .expect("validated workshop scope");
        assert_eq!(scope.workshop_id, workshop);
        assert_eq!(scope.principal_id, principal.user_id);
        assert_eq!(scope.role, WorkshopRole::StudioManager);
        assert_eq!(scope.authority_epoch, 7);
        assert_eq!(scope.permission, WorkshopPermission::ManageMembers);
    }

    #[tokio::test]
    async fn workshop_guard_rejects_invalid_ids_before_the_handler() {
        let (status, state, _) = probe_request(
            "not-a-uuid",
            WorkshopPermission::ViewWorkshop,
            Some(WorkshopRole::Owner),
            true,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(state.hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn workshop_guard_rejects_membership_from_another_workshop() {
        let authorized_workshop = Uuid::new_v4();
        let requested_workshop = Uuid::new_v4();
        let (lookup, _) = fake_lookup(authorized_workshop, Some(WorkshopRole::Owner));
        let state = Arc::new(ProbeState {
            hits: AtomicUsize::new(0),
            scope: Mutex::new(None),
        });
        let method = guarded_method(
            MethodRouter::<Arc<ProbeState>>::new().get(workshop_probe),
            lookup,
            RouteAccess::Workshop(WorkshopPermission::ViewWorkshop),
        );
        let app = Router::new()
            .route("/{id}", method)
            .with_state(state.clone());
        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/{requested_workshop}"))
                    .header(header::AUTHORIZATION, "Bearer test")
                    .body(Body::empty())
                    .expect("probe request"),
            )
            .await
            .expect("probe response");

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(state.hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn platform_guard_authorizes_once_and_inserts_platform_scope() {
        struct PlatformProbeState {
            hits: AtomicUsize,
            principal_id: Mutex<Option<Uuid>>,
            permission: Mutex<Option<PlatformPermission>>,
        }

        async fn platform_probe(
            State(state): State<Arc<PlatformProbeState>>,
            Extension(scope): Extension<PlatformScope>,
        ) -> StatusCode {
            state.hits.fetch_add(1, Ordering::SeqCst);
            *state.principal_id.lock().expect("probe principal lock") =
                Some(scope.principal().user_id);
            *state.permission.lock().expect("probe permission lock") = Some(scope.permission());
            StatusCode::NO_CONTENT
        }

        let principal = Principal {
            user_id: Uuid::new_v4(),
            issuer: "https://auth.example.test".into(),
            subject: "platform-subject".into(),
            email: "operator@example.test".into(),
            recent_strong_authentication: true,
        };
        let role_lookups = Arc::new(AtomicUsize::new(0));
        let lookup: Arc<dyn RouteAuthorizationLookup> = Arc::new(FakeLookup {
            principal: principal.clone(),
            authority: None,
            platform_roles: vec!["release_operator".into()],
            platform_failure: false,
            platform_role_lookups: role_lookups.clone(),
        });
        let state = Arc::new(PlatformProbeState {
            hits: AtomicUsize::new(0),
            principal_id: Mutex::new(None),
            permission: Mutex::new(None),
        });
        let denied_method = guarded_method(
            MethodRouter::<Arc<PlatformProbeState>>::new().get(platform_probe),
            lookup.clone(),
            RouteAccess::Platform(PlatformPermission::AdministerPlatform),
        );
        let denied_app = Router::new()
            .route("/", denied_method)
            .with_state(state.clone());
        let denied = denied_app
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header(header::AUTHORIZATION, "Bearer test")
                    .body(Body::empty())
                    .expect("probe request"),
            )
            .await
            .expect("probe response");
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        assert_eq!(state.hits.load(Ordering::SeqCst), 0);
        assert_eq!(role_lookups.load(Ordering::SeqCst), 1);

        let method = guarded_method(
            MethodRouter::<Arc<PlatformProbeState>>::new().get(platform_probe),
            lookup,
            RouteAccess::Platform(PlatformPermission::OperateFleet),
        );
        let app = Router::new().route("/", method).with_state(state.clone());
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header(header::AUTHORIZATION, "Bearer test")
                    .body(Body::empty())
                    .expect("probe request"),
            )
            .await
            .expect("probe response");

        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(state.hits.load(Ordering::SeqCst), 1);
        assert_eq!(role_lookups.load(Ordering::SeqCst), 2);
        assert_eq!(
            *state.principal_id.lock().expect("probe principal lock"),
            Some(principal.user_id)
        );
        assert_eq!(
            *state.permission.lock().expect("probe permission lock"),
            Some(PlatformPermission::OperateFleet)
        );
    }
}
