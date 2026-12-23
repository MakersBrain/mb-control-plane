//! Request identifier validation and response propagation.

use axum::body::Body;
use axum::http::{HeaderName, HeaderValue, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use uuid::Uuid;

/// Stable HTTP header carrying the request identifier.
pub const REQUEST_ID_HEADER: HeaderName = HeaderName::from_static("x-request-id");

/// Validated identifier attached to each request before tracing and handlers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestId(Uuid);

impl RequestId {
    /// Returns the validated UUID.
    pub fn get(self) -> Uuid {
        self.0
    }
}

/// Validates a caller request ID or generates one, then echoes it on response.
pub async fn ensure_request_id(mut request: Request<Body>, next: Next) -> Response {
    let request_id = request
        .headers()
        .get(&REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| Uuid::parse_str(value).ok())
        .unwrap_or_else(Uuid::new_v4);
    let Ok(header_value) = HeaderValue::from_str(&request_id.to_string()) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    request
        .headers_mut()
        .insert(REQUEST_ID_HEADER, header_value.clone());
    request.extensions_mut().insert(RequestId(request_id));
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(REQUEST_ID_HEADER, header_value);
    response
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::routing::get;
    use tower::ServiceExt as _;

    use super::*;

    #[tokio::test]
    async fn supplied_uuid_is_validated_and_echoed() {
        let application = Router::new()
            .route("/", get(|| async { StatusCode::NO_CONTENT }))
            .layer(axum::middleware::from_fn(ensure_request_id));
        let supplied = Uuid::new_v4();
        let response = application
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header(REQUEST_ID_HEADER, supplied.to_string())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.headers().get(REQUEST_ID_HEADER),
            Some(&HeaderValue::from_str(&supplied.to_string()).unwrap())
        );
    }

    #[tokio::test]
    async fn malformed_request_id_is_replaced_with_a_fresh_uuid() {
        let application = Router::new()
            .route("/", get(|| async { StatusCode::NO_CONTENT }))
            .layer(axum::middleware::from_fn(ensure_request_id));
        let response = application
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header(REQUEST_ID_HEADER, "unbounded-client-value")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let generated = response
            .headers()
            .get(REQUEST_ID_HEADER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| Uuid::parse_str(value).ok());
        assert!(generated.is_some());
    }
}
