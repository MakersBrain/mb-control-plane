//! Public router metadata shared by executable composition and OpenAPI emission.

use control_domain::WorkshopPermission;

use crate::authentication::PlatformPermission;

/// Authentication and authorization required before a public handler runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteAccess {
    /// No bearer credential is required.
    Public,
    /// A valid bearer is required, but the local principal may not exist yet.
    VerifiedBearer,
    /// A valid bearer bound to a local principal is required.
    Authenticated,
    /// Current workshop membership with the specified permission is required.
    Workshop(WorkshopPermission),
    /// Current platform authority with the specified permission is required.
    Platform(PlatformPermission),
}

impl RouteAccess {
    /// Returns the OpenAPI security scheme that mirrors this executable policy.
    #[must_use]
    pub const fn security_scheme(self) -> Option<&'static str> {
        match self {
            Self::Public => None,
            Self::VerifiedBearer | Self::Authenticated | Self::Workshop(_) => Some("rauthy"),
            Self::Platform(_) => Some("rauthyOperator"),
        }
    }
}

/// One public operation emitted by executable route composition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicRouteSpec {
    /// Axum/OpenAPI path template.
    pub path: &'static str,
    /// Lowercase HTTP method.
    pub method: &'static str,
    /// Diagnostic handler identity used by the checked-in security inventory.
    pub handler: &'static str,
    /// Executable authorization policy and OpenAPI security source.
    pub access: RouteAccess,
}

/// Derives the stable generated-client operation identifier.
#[must_use]
pub fn operation_id(method: &str, path: &str) -> String {
    let mut result = method.to_owned();
    let mut uppercase = true;
    for character in path.chars() {
        if character.is_ascii_alphanumeric() {
            if uppercase {
                result.extend(character.to_uppercase());
                uppercase = false;
            } else {
                result.push(character);
            }
        } else {
            uppercase = true;
        }
    }
    result
}

/// Returns the exact documented success statuses for a public operation.
#[must_use]
pub fn success_statuses(path: &str, method: &str) -> &'static [&'static str] {
    if method == "get" {
        return &["200"];
    }
    match (path, method) {
        ("/v1/privacy/requests/{id}/export", "post")
        | ("/v1/workshops/{id}/database/backups/{recovery_id}/download", "post")
        | ("/v1/invitations/validate", "post")
        | ("/v1/workshops/{id}/email/smtp", "post")
        | ("/v1/workshops/{id}/email/smtp", "delete") => &["200"],
        ("/v1/invitations/{id}", "delete") => &["202", "204"],
        ("/v1/platform/releases/{id}/retry-failed-tenants", "post") => &[],
        ("/v1/identity/link", "post") => &["200", "201", "202"],
        ("/v1/platform/roles", "post")
        | ("/v1/privacy/requests", "post")
        | ("/v1/platform/privacy/incidents", "post")
        | ("/v1/platform/privacy/legal-holds", "post")
        | ("/v1/workshops/{id}/domains", "post") => &["201", "202"],
        ("/v1/platform/roles/{id}", "delete")
        | ("/v1/platform/privacy/requests/{id}/decision", "post")
        | ("/v1/platform/privacy/processor-tasks/{id}/acknowledge", "post")
        | ("/v1/platform/privacy/incidents/{id}/assessment", "post")
        | ("/v1/platform/privacy/legal-holds/{id}/release", "post")
        | ("/v1/workshops/{id}/modules/{module_key}/enable", "post")
        | ("/v1/ownership-transfers/{id}/accept", "post")
        | ("/v1/workshops/{id}/webshop/onboarding/complete", "post")
        | ("/v1/workshops/{id}/webshop/deactivate", "post")
        | ("/v1/workshops/{id}/carrier-secrets", "post")
        | ("/v1/workshops/{id}/carrier-secrets/{secret_id}", "delete")
        | ("/v1/workshops/{id}/domains/{domain_id}/verify", "post") => &["200", "202"],
        _ => &["202"],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn executable_access_maps_to_exact_openapi_security_domains() {
        assert_eq!(RouteAccess::Public.security_scheme(), None);
        assert_eq!(
            RouteAccess::VerifiedBearer.security_scheme(),
            Some("rauthy")
        );
        assert_eq!(RouteAccess::Authenticated.security_scheme(), Some("rauthy"));
        assert_eq!(
            RouteAccess::Workshop(WorkshopPermission::ManageDatabase).security_scheme(),
            Some("rauthy")
        );
        assert_eq!(
            RouteAccess::Platform(PlatformPermission::OperateFleet).security_scheme(),
            Some("rauthyOperator")
        );
    }

    #[test]
    fn operation_identifiers_and_success_statuses_preserve_wire_contracts() {
        assert_eq!(operation_id("get", "/v1/me"), "getV1Me");
        assert_eq!(
            operation_id("post", "/v1/workshops/{id}/database/restores"),
            "postV1WorkshopsIdDatabaseRestores"
        );
        assert_eq!(success_statuses("/v1/me", "get"), &["200"]);
        assert_eq!(
            success_statuses("/v1/identity/link", "post"),
            &["200", "201", "202"]
        );
        assert_eq!(
            success_statuses("/v1/invitations/{id}", "delete"),
            &["202", "204"]
        );
        assert!(
            success_statuses("/v1/platform/releases/{id}/retry-failed-tenants", "post").is_empty()
        );
    }
}
