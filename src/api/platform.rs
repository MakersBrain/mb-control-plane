use super::*;

pub(super) fn platform_error(error: control_api::platform::PlatformError) -> ApiError {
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

pub(crate) use control_api::platform::AdoptReleaseBody;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gone_platform_error_preserves_http_taxonomy() {
        let response = platform_error(control_api::platform::PlatformError::Gone(
            "the export is expired, consumed, or unavailable",
        ))
        .into_response();
        assert_eq!(response.status(), StatusCode::GONE);
    }
}
