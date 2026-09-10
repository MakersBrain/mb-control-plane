//! Shared route authorization middleware and authority proofs.
//!
//! The application binary supplies the persistence-backed lookup adapter;
//! route composition and request admission stay owned by `control-api`.

use async_trait::async_trait;
use axum::extract::rejection::RawPathParamsRejection;
use axum::extract::{RawPathParams, Request as AxumRequest, State};
use axum::http::HeaderMap;
use axum::middleware::Next;
use axum::response::Response;
use control_domain::{WorkshopPermission, WorkshopRole};
use uuid::Uuid;

use crate::authentication::{
    PlatformPermission, Principal, VerifiedToken, WorkshopRouteMembership,
};
use crate::error::{ApiErrorKind, BoundedInternalError, into_response};
use crate::router::RouteAccess;

/// A workshop authority admitted by route middleware.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct WorkshopScope {
    /// Addressed workshop.
    pub workshop_id: Uuid,
    /// Authenticated principal.
    pub principal_id: Uuid,
    /// Current membership role.
    pub role: WorkshopRole,
    /// Membership authority epoch.
    pub authority_epoch: i32,
    /// Permission used for admission.
    pub permission: WorkshopPermission,
}

/// A platform authority admitted by route middleware.
#[derive(Debug, Clone)]
pub struct PlatformScope {
    principal: Principal,
    permission: PlatformPermission,
}

impl PlatformScope {
    /// Creates an admitted platform scope.
    #[must_use]
    pub fn new(principal: Principal, permission: PlatformPermission) -> Self {
        Self {
            principal,
            permission,
        }
    }
    /// Returns the authenticated principal.
    #[must_use]
    pub fn principal(&self) -> &Principal {
        &self.principal
    }
    /// Returns the permission admitted for this request.
    #[must_use]
    pub fn permission(&self) -> PlatformPermission {
        self.permission
    }
}

/// Internal route credential policy selected by route composition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InternalRouteAccess {
    /// A tenant bridge with an ID in its path.
    TenantBridgePath,
    /// A tenant bridge whose ID is carried in a validated body.
    TenantBridgeBody,
    /// An internal service credential.
    InternalService,
    /// The mail-event gateway credential.
    MailEventGateway,
    /// The release publisher credential.
    ReleasePublisher,
    /// The metrics reader credential.
    MetricsReader,
}

/// Opaque proof that internal middleware admitted the exact request.
#[derive(Debug, Clone, Copy)]
pub struct InternalRouteAuthority {
    access: InternalRouteAccess,
    workshop_id: Option<Uuid>,
}

impl InternalRouteAuthority {
    /// Mints an authority after credential admission.
    #[must_use]
    pub fn new(access: InternalRouteAccess, workshop_id: Option<Uuid>) -> Self {
        Self {
            access,
            workshop_id,
        }
    }
    /// Verifies that a handler consumes the authority it requested.
    pub fn require(
        &self,
        access: InternalRouteAccess,
        workshop_id: Option<Uuid>,
    ) -> Result<(), ApiErrorKind> {
        if self.access == access && self.workshop_id == workshop_id {
            Ok(())
        } else {
            Err(ApiErrorKind::Internal(BoundedInternalError::new(
                ["internal"],
                false,
            )))
        }
    }
}

/// Lookup capability used by public route authorization middleware.
#[async_trait]
pub trait RouteAuthorizationLookup: Send + Sync {
    /// Verifies a bearer token.
    async fn verify_bearer(&self, headers: &HeaderMap) -> Result<VerifiedToken, ApiErrorKind>;
    /// Resolves the authenticated principal.
    async fn principal(&self, headers: &HeaderMap) -> Result<Principal, ApiErrorKind>;
    /// Resolves current workshop membership.
    async fn membership(
        &self,
        principal_id: Uuid,
        workshop_id: Uuid,
    ) -> Result<WorkshopRouteMembership, ApiErrorKind>;
    /// Resolves current platform roles.
    async fn platform_roles(&self, principal: &Principal) -> Result<Vec<String>, ApiErrorKind>;
}

/// Lookup capability used by internal route authorization middleware.
#[async_trait]
pub trait InternalRouteAuthorizationLookup: Send + Sync {
    /// Authorizes a credential and optional workshop scope.
    async fn authorize_internal_route(
        &self,
        access: InternalRouteAccess,
        workshop_id: Option<Uuid>,
        headers: &HeaderMap,
    ) -> Result<(), ApiErrorKind>;
}

#[derive(Clone)]
/// Middleware state for public route authorization.
pub struct RouteAuthorization {
    lookup: std::sync::Arc<dyn RouteAuthorizationLookup>,
    access: RouteAccess,
}

async fn enforce_route_access(
    State(authorization): State<RouteAuthorization>,
    raw_path: Result<RawPathParams, RawPathParamsRejection>,
    headers: HeaderMap,
    mut request: AxumRequest,
    next: Next,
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
        Err(error) => return into_response(error),
    };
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
) -> Result<RouteIdentity, ApiErrorKind> {
    match authorization.access {
        RouteAccess::Public => Err(ApiErrorKind::Internal(BoundedInternalError::new(
            ["internal"],
            false,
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
                return Err(ApiErrorKind::Forbidden);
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
                return Err(ApiErrorKind::Forbidden);
            }
            Ok(RouteIdentity::Platform {
                scope: PlatformScope::new(principal.clone(), permission),
                principal,
            })
        }
    }
}

fn workshop_id(raw_path: Option<&RawPathParams>) -> Result<Uuid, ApiErrorKind> {
    let raw = raw_path
        .ok_or_else(|| ApiErrorKind::Internal(BoundedInternalError::new(["internal"], false)))?;
    let value = raw
        .iter()
        .find_map(|(name, value)| (name == "id").then_some(value))
        .ok_or_else(|| ApiErrorKind::Internal(BoundedInternalError::new(["internal"], false)))?;
    value
        .parse()
        .map_err(|_| ApiErrorKind::Validation("workshop id must be a UUID"))
}

/// Adds public authorization middleware to a method router.
pub fn guarded_method<S>(
    method: axum::routing::MethodRouter<S>,
    lookup: std::sync::Arc<dyn RouteAuthorizationLookup>,
    access: RouteAccess,
) -> axum::routing::MethodRouter<S>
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
/// Middleware state for internal credential authorization.
pub struct InternalRouteAuthorization {
    lookup: std::sync::Arc<dyn InternalRouteAuthorizationLookup>,
    access: InternalRouteAccess,
}

async fn enforce_internal_route_access(
    State(authorization): State<InternalRouteAuthorization>,
    raw_path: Result<RawPathParams, RawPathParamsRejection>,
    headers: HeaderMap,
    mut request: AxumRequest,
    next: Next,
) -> Response {
    let workshop_id = match authorization.access {
        InternalRouteAccess::TenantBridgePath => match internal_workshop_id(raw_path.as_ref().ok())
        {
            Ok(id) => Some(id),
            Err(error) => return into_response(error),
        },
        _ => None,
    };
    if let Err(error) = authorization
        .lookup
        .authorize_internal_route(authorization.access, workshop_id, &headers)
        .await
    {
        return into_response(error);
    }
    request.extensions_mut().insert(InternalRouteAuthority {
        access: authorization.access,
        workshop_id,
    });
    next.run(request).await
}

fn internal_workshop_id(raw_path: Option<&RawPathParams>) -> Result<Uuid, ApiErrorKind> {
    let raw = raw_path
        .ok_or_else(|| ApiErrorKind::Internal(BoundedInternalError::new(["internal"], false)))?;
    let value = raw
        .iter()
        .find_map(|(name, value)| (name == "workshop_id").then_some(value))
        .ok_or_else(|| ApiErrorKind::Internal(BoundedInternalError::new(["internal"], false)))?;
    value
        .parse()
        .map_err(|_| ApiErrorKind::Validation("workshop id must be a UUID"))
}

/// Adds internal credential middleware to a method router.
pub fn guarded_internal_method<S>(
    method: axum::routing::MethodRouter<S>,
    lookup: std::sync::Arc<dyn InternalRouteAuthorizationLookup>,
    access: InternalRouteAccess,
) -> axum::routing::MethodRouter<S>
where
    S: Clone + Send + Sync + 'static,
{
    if access == InternalRouteAccess::TenantBridgeBody {
        method
    } else {
        method.route_layer(axum::middleware::from_fn_with_state(
            InternalRouteAuthorization { lookup, access },
            enforce_internal_route_access,
        ))
    }
}

/// Inserts a package-owned metrics scope after internal metrics admission.
pub async fn enforce_metrics_scope(mut request: AxumRequest, next: Next) -> Response {
    let authorized = request
        .extensions()
        .get::<InternalRouteAuthority>()
        .is_some_and(|authority| {
            authority
                .require(InternalRouteAccess::MetricsReader, None)
                .is_ok()
        });
    if !authorized {
        return into_response(ApiErrorKind::Internal(BoundedInternalError::new(
            ["internal"],
            false,
        )));
    }
    request
        .extensions_mut()
        .insert(crate::metrics::MetricsScope);
    next.run(request).await
}

/// Exposes a route's internal authorization state to composition adapters.
pub fn internal_authorization(
    lookup: std::sync::Arc<dyn InternalRouteAuthorizationLookup>,
    access: InternalRouteAccess,
) -> InternalRouteAuthorization {
    InternalRouteAuthorization { lookup, access }
}
