//! Custom-domain wire contracts, validation, and safe projection.

use control_persistence::api_domains::{ApiDomainList, ApiDomainRecord};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Host;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::timestamp::{TimestampError, format_api_timestamp};

/// Request body for claiming a custom storefront hostname.
#[derive(Deserialize, ToSchema)]
pub struct CustomDomainCreateBody {
    /// Candidate registrable hostname without a URL path or port.
    pub hostname: String,
}

/// One bounded provider edge-verification record.
#[derive(Serialize, ToSchema)]
pub struct EdgeVerificationRecordResponse {
    #[serde(rename = "type")]
    record_type: String,
    name: String,
    value: String,
}

/// Public custom-domain state.
#[derive(Serialize, ToSchema)]
pub struct WebshopDomainResponse {
    id: Option<Uuid>,
    hostname: String,
    kind: String,
    state: String,
    desired_state: String,
    dns_state: String,
    certificate_state: String,
    verification_name: Option<String>,
    verification_value: Option<String>,
    routing_name: Option<String>,
    routing_target: Option<String>,
    ownership_verified_at: Option<String>,
    last_health_checked_at: Option<String>,
    last_error_class: Option<String>,
    canonical: bool,
    redirect_target: Option<String>,
    edge_verification_records: Vec<EdgeVerificationRecordResponse>,
    operation_id: Option<Uuid>,
    version: i64,
    can_manage: bool,
}

fn reserved_suffix(hostname: &str) -> bool {
    const RESERVED: [&str; 9] = [
        "localhost",
        "local",
        "internal",
        "invalid",
        "example",
        "test",
        "onion",
        "home",
        "corp",
    ];
    RESERVED
        .iter()
        .any(|suffix| hostname == *suffix || hostname.ends_with(&format!(".{suffix}")))
}

/// Normalizes and validates one untrusted custom storefront hostname.
pub fn normalize_custom_hostname(value: &str, tenant_domain: &str) -> Result<String, &'static str> {
    let candidate = value
        .trim()
        .trim_end_matches('.')
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    if candidate.contains('/') || candidate.contains(':') || candidate.len() > 253 {
        return Err("enter a hostname without a path or port");
    }
    let normalized = match Host::parse(candidate).map_err(|_| "hostname is invalid")? {
        Host::Domain(domain) => domain.to_ascii_lowercase(),
        Host::Ipv4(_) | Host::Ipv6(_) => return Err("IP addresses cannot be connected"),
    };
    if psl::domain_str(&normalized).is_none() {
        return Err("a registrable domain or subdomain is required");
    }
    if reserved_suffix(&normalized) {
        return Err("reserved hostnames cannot be connected");
    }
    if normalized == tenant_domain
        || normalized.ends_with(&format!(".{tenant_domain}"))
        || [
            "makersbrain.com",
            "makersbrain.app",
            "makersbrain.net",
            "makersbrain.org",
        ]
        .iter()
        .any(|zone| normalized == *zone || normalized.ends_with(&format!(".{zone}")))
    {
        return Err("MakersBrain-owned hostnames cannot be connected as custom domains");
    }
    if normalized.split('.').any(|label| {
        label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    }) {
        return Err("hostname labels are invalid");
    }
    Ok(normalized)
}

fn edge_verification_records(value: Value) -> Vec<EdgeVerificationRecordResponse> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .take(32)
        .filter_map(|candidate| {
            let candidate = candidate.as_object()?;
            let bounded = |key: &str, maximum: usize| {
                candidate
                    .get(key)?
                    .as_str()
                    .filter(|value| !value.is_empty() && value.len() <= maximum)
                    .map(ToOwned::to_owned)
            };
            Some(EdgeVerificationRecordResponse {
                record_type: bounded("type", 16)?,
                name: bounded("name", 253)?,
                value: bounded("value", 4096)?,
            })
        })
        .collect()
}

/// Projects one persistence-owned record into its bounded wire representation.
pub fn render_domain(
    row: ApiDomainRecord,
    can_manage: bool,
) -> Result<WebshopDomainResponse, TimestampError> {
    Ok(WebshopDomainResponse {
        id: Some(row.id),
        hostname: row.hostname.clone(),
        kind: "custom_domain".into(),
        state: row.state,
        desired_state: row.desired_state,
        dns_state: row.dns_state,
        certificate_state: row.certificate_state,
        verification_name: Some(row.verification_name),
        verification_value: Some(row.verification_value),
        routing_name: Some(row.hostname),
        routing_target: Some(row.routing_target),
        ownership_verified_at: row
            .ownership_verified_at
            .map(format_api_timestamp)
            .transpose()?,
        last_health_checked_at: row
            .last_health_checked_at
            .map(format_api_timestamp)
            .transpose()?,
        last_error_class: row.last_error_class,
        canonical: row.canonical,
        redirect_target: row.redirect_target,
        edge_verification_records: edge_verification_records(row.edge_verification_records),
        operation_id: row.operation_id,
        version: row.version,
        can_manage,
    })
}

/// Projects a coherent custom-domain listing, including its platform hostname.
pub fn render_domain_list(
    listing: ApiDomainList,
    can_manage: bool,
) -> Result<Vec<WebshopDomainResponse>, TimestampError> {
    let platform_is_canonical = listing.domains.iter().all(|row| !row.canonical);
    let mut result = vec![WebshopDomainResponse {
        id: None,
        hostname: listing.platform_hostname,
        kind: "platform_subdomain".into(),
        state: "active".into(),
        desired_state: "active".into(),
        dns_state: "verified".into(),
        certificate_state: "active".into(),
        verification_name: None,
        verification_value: None,
        routing_name: None,
        routing_target: None,
        ownership_verified_at: None,
        last_health_checked_at: None,
        last_error_class: None,
        canonical: platform_is_canonical,
        redirect_target: None,
        edge_verification_records: Vec::new(),
        operation_id: None,
        version: 1,
        can_manage,
    }];
    result.extend(
        listing
            .domains
            .into_iter()
            .map(|row| render_domain(row, can_manage))
            .collect::<Result<Vec<_>, _>>()?,
    );
    Ok(result)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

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
        for hostname in ["127.0.0.1", "co.uk", "shop.makersbrain.com", "shop.example"] {
            assert!(normalize_custom_hostname(hostname, "makersbrain.com").is_err());
        }
        for zone in [
            "makersbrain.com",
            "makersbrain.app",
            "makersbrain.net",
            "makersbrain.org",
        ] {
            assert!(normalize_custom_hostname(&format!("shop.{zone}"), "tenant.invalid").is_err());
        }
    }

    #[test]
    fn edge_verification_projection_exposes_only_complete_typed_records() {
        let records = edge_verification_records(json!([
            {"type":"txt","name":"_acme.example.test","value":"proof","provider_debug":"private"},
            {"type":"txt","name":"missing-value.example.test"},
            "invalid"
        ]));
        assert_eq!(records.len(), 1);
        assert_eq!(
            serde_json::to_value(&records).unwrap(),
            json!([{"type":"txt","name":"_acme.example.test","value":"proof"}])
        );
    }
}
