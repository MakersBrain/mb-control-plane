//! Provider adapters used by the invoice and inventory extraction broker.

pub mod azure;
pub mod inventory_vision;
pub mod openai_document;
pub mod product_lookup;

use futures_util::StreamExt as _;
use reqwest::StatusCode;

use control_domain::IntegrationError;

pub(crate) fn classify_status(status: StatusCode) -> IntegrationError {
    match status.as_u16() {
        400 | 409 | 422 => IntegrationError::Rejected,
        401 | 403 => IntegrationError::Unauthorized,
        404 => IntegrationError::NotFound,
        413 => IntegrationError::TooLarge,
        429 => IntegrationError::RateLimited {
            retry_after_seconds: None,
        },
        500..=599 => IntegrationError::Unavailable,
        _ => IntegrationError::ContractDrift,
    }
}

pub(crate) async fn bounded_body(
    response: reqwest::Response,
    maximum: usize,
) -> Result<Vec<u8>, IntegrationError> {
    let announced = response.content_length();
    if announced.is_some_and(|size| size > maximum as u64) {
        return Err(IntegrationError::TooLarge);
    }
    let capacity = announced
        .and_then(|size| usize::try_from(size).ok())
        .unwrap_or(0)
        .min(maximum);
    let mut body = Vec::with_capacity(capacity);
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| IntegrationError::Unavailable)?;
        let next = body
            .len()
            .checked_add(chunk.len())
            .ok_or(IntegrationError::TooLarge)?;
        if next > maximum {
            return Err(IntegrationError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_statuses_have_stable_retry_and_safety_classes() {
        assert_eq!(
            classify_status(StatusCode::UNAUTHORIZED),
            IntegrationError::Unauthorized
        );
        assert_eq!(
            classify_status(StatusCode::TOO_MANY_REQUESTS),
            IntegrationError::RateLimited {
                retry_after_seconds: None
            }
        );
        assert!(classify_status(StatusCode::SERVICE_UNAVAILABLE).retryable());
        assert!(!classify_status(StatusCode::UNAUTHORIZED).retryable());
    }
}
