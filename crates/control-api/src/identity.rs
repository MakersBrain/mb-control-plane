//! Current authenticated identity HTTP route.

use std::sync::Arc;

use async_trait::async_trait;
use axum::response::Response;
use axum::routing::get;
use axum::{Extension, Json, Router};

use crate::authentication::Principal;
use crate::contracts::MeResponse;
use crate::error::{ApiErrorKind, BoundedInternalError};
use crate::router::{PublicRouteSpec, RouteAccess};

const ME_ROUTE: PublicRouteSpec = PublicRouteSpec {
    path: "/v1/me",
    method: "get",
    handler: "me",
    access: RouteAccess::Authenticated,
};

/// Bounded failure returned by the current-identity projection.
#[derive(Debug)]
pub enum CurrentIdentityError {
    /// The durable identity projection is absent.
    NotFound,
    /// Persistence failed without exposing sensitive diagnostics.
    Internal(BoundedInternalError),
}

impl axum::response::IntoResponse for CurrentIdentityError {
    fn into_response(self) -> Response {
        match self {
            Self::NotFound => crate::error::into_response(ApiErrorKind::NotFound),
            Self::Internal(error) => crate::error::into_response(ApiErrorKind::Internal(error)),
        }
    }
}

/// Least-capability role projection required by the current-identity route.
#[async_trait]
pub trait CurrentIdentityCapability: Send + Sync {
    /// Returns the principal's current durable platform roles.
    async fn platform_roles(
        &self,
        principal: &Principal,
    ) -> Result<Vec<String>, CurrentIdentityError>;
}

/// Builds the authenticated current-identity route.
pub fn me_router<S>(identity: Arc<dyn CurrentIdentityCapability>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(ME_ROUTE.path, get(me))
        .layer(Extension(identity))
}

/// Returns authoritative route and authorization metadata for `/v1/me`.
#[must_use]
pub const fn me_route_spec() -> PublicRouteSpec {
    ME_ROUTE
}

async fn me(
    Extension(identity): Extension<Arc<dyn CurrentIdentityCapability>>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<MeResponse>, CurrentIdentityError> {
    let roles = identity.platform_roles(&principal).await?;
    Ok(Json(MeResponse {
        id: principal.user_id,
        email: principal.email,
        subject: principal.subject,
        is_operator: !roles.is_empty(),
        platform_roles: roles,
        recent_strong_authentication: principal.recent_strong_authentication,
    }))
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use serde_json::{Value, json};
    use tower::ServiceExt as _;
    use uuid::Uuid;

    use super::*;

    struct FakeIdentity {
        roles: Vec<String>,
    }

    #[async_trait]
    impl CurrentIdentityCapability for FakeIdentity {
        async fn platform_roles(
            &self,
            _principal: &Principal,
        ) -> Result<Vec<String>, CurrentIdentityError> {
            Ok(self.roles.clone())
        }
    }

    #[tokio::test]
    async fn route_owns_exact_current_identity_projection_and_metadata() {
        let user_id = Uuid::new_v4();
        let principal = Principal {
            user_id,
            issuer: "https://identity.example.test".into(),
            subject: "subject-42".into(),
            email: "member@example.test".into(),
            recent_strong_authentication: true,
        };
        let mut request = Request::builder()
            .uri(ME_ROUTE.path)
            .body(Body::empty())
            .expect("current identity request");
        request.extensions_mut().insert(principal);
        let response = me_router::<()>(Arc::new(FakeIdentity {
            roles: vec!["release_operator".into()],
        }))
        .oneshot(request)
        .await
        .expect("current identity response");

        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("current identity response body");
        let payload: Value = serde_json::from_slice(&body).expect("current identity JSON");
        assert_eq!(
            payload,
            json!({
                "id": user_id,
                "email": "member@example.test",
                "subject": "subject-42",
                "is_operator": true,
                "platform_roles": ["release_operator"],
                "recent_strong_authentication": true
            })
        );
        assert_eq!(
            me_route_spec(),
            PublicRouteSpec {
                path: "/v1/me",
                method: "get",
                handler: "me",
                access: RouteAccess::Authenticated,
            }
        );
    }
}
