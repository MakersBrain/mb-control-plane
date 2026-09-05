//! Webshop dashboard contracts and deterministic application projection.

use control_persistence::api_webshop::{WebshopCompletionReadiness, WebshopDashboardSnapshot};
use serde::Serialize;
use serde_json::{Value, json};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::timestamp::{TimestampError, format_api_timestamp};

/// One webshop readiness check.
#[derive(Debug, Serialize, ToSchema)]
pub struct WebshopCheckResponse {
    key: String,
    label: String,
    ready: bool,
    count: Option<i64>,
    next_action: String,
    href: Option<String>,
}

/// One bounded operational issue shown on the webshop dashboard.
#[derive(Debug, Serialize, ToSchema)]
pub struct WebshopIssueResponse {
    key: String,
    category: String,
    state: String,
    count: i64,
    safe_error_class: Option<String>,
    next_action: String,
    href: Option<String>,
    operation_id: Option<Uuid>,
    can_retry: bool,
}

/// Complete webshop onboarding dashboard response.
#[derive(Debug, Serialize, ToSchema)]
pub struct WebshopDashboardResponse {
    state: String,
    version: i64,
    etag: String,
    operation_id: Option<Uuid>,
    operation_state: Option<String>,
    last_checked_at: Option<String>,
    completed_at: Option<String>,
    checks: Vec<WebshopCheckResponse>,
    issues: Vec<WebshopIssueResponse>,
    can_manage: bool,
    odoo_url: Option<String>,
}

/// Accepted webshop-onboarding command response.
#[derive(Debug, Serialize, ToSchema)]
pub struct WebshopOnboardingCommandResponse {
    operation_id: Option<Uuid>,
    state: String,
    version: i64,
}

fn bool_field(value: &Value, key: &str) -> bool {
    value.get(key).and_then(Value::as_bool).unwrap_or(false)
}

/// Returns whether locked onboarding evidence permits completion.
pub fn completion_is_ready(readiness: &WebshopCompletionReadiness) -> bool {
    readiness.state == "ready"
        && bool_field(&readiness.observation, "launch_ready")
        && readiness.odoo_issues.as_array().is_some_and(Vec::is_empty)
        && readiness.platform_ready
        && readiness.blocking_count == 0
}

fn count_field(value: &Value, key: &str) -> Option<i64> {
    value.get(key).and_then(Value::as_i64)
}

fn configuration_check(
    observation: &Value,
    key: &str,
    label: &str,
    count_key: Option<&str>,
    odoo_url: Option<&str>,
) -> WebshopCheckResponse {
    WebshopCheckResponse {
        key: key.into(),
        label: label.into(),
        ready: bool_field(observation, key),
        count: count_key.and_then(|name| count_field(observation, name)),
        next_action: format!("Configure {label} in Odoo, then refresh this check."),
        href: odoo_url.map(|url| format!("{url}/odoo/settings")),
    }
}

/// Renders one durable dashboard snapshot without performing external effects.
pub fn render_dashboard(
    snapshot: WebshopDashboardSnapshot,
    workshop_id: Uuid,
    can_manage: bool,
    odoo_url: Option<String>,
) -> Result<WebshopDashboardResponse, TimestampError> {
    let row = snapshot.onboarding.as_ref();
    let observation = row.map_or_else(|| json!({}), |value| value.observation.clone());
    let mut checks = vec![WebshopCheckResponse {
        key: "pack".into(),
        label: "Webshop pack".into(),
        ready: snapshot.route.module_enabled,
        count: None,
        next_action: "Enable the Webshop module for this workshop.".into(),
        href: Some(format!("/workshops/{workshop_id}/modules")),
    }];
    checks.extend([
        configuration_check(
            &observation,
            "catalog",
            "a published catalogue",
            Some("product_count"),
            odoo_url.as_deref(),
        ),
        configuration_check(
            &observation,
            "online_payment",
            "a production online payment provider",
            Some("payment_count"),
            odoo_url.as_deref(),
        ),
        configuration_check(
            &observation,
            "fulfilment",
            "a published shipping or collection method",
            Some("fulfilment_count"),
            odoo_url.as_deref(),
        ),
        configuration_check(
            &observation,
            "sender",
            "the transactional sender",
            None,
            odoo_url.as_deref(),
        ),
        configuration_check(
            &observation,
            "domain",
            "the public store URL",
            None,
            odoo_url.as_deref(),
        ),
        configuration_check(
            &observation,
            "returns",
            "the returns policy",
            None,
            odoo_url.as_deref(),
        ),
        WebshopCheckResponse {
            key: "platform_route".into(),
            label: "Reachable platform service".into(),
            ready: snapshot.route.public_hostname.is_some()
                && snapshot.route.service_health == "ready",
            count: None,
            next_action:
                "Retry the failed platform operation or ask support to restore the Odoo service."
                    .into(),
            href: None,
        },
    ]);

    let mut issues = Vec::new();
    if let Some(row) = row {
        if let Some(error) = &row.last_error_class {
            issues.push(WebshopIssueResponse {
                key: "readiness-observation".into(),
                category: "onboarding".into(),
                state: "action_required".into(),
                count: 1,
                safe_error_class: Some(error.clone()),
                next_action: "Retry the readiness check after the Odoo service is available."
                    .into(),
                href: None,
                operation_id: row.operation_id,
                can_retry: row.operation_state.as_deref() == Some("dead_letter"),
            });
        }
        if let Some(entries) = row.odoo_issues.as_array() {
            for entry in entries {
                let Some(kind) = entry.get("kind").and_then(Value::as_str) else {
                    continue;
                };
                let count = entry.get("count").and_then(Value::as_i64).unwrap_or(0);
                let action_path = entry.get("action_path").and_then(Value::as_str);
                let next_action = match kind {
                    "payment" => "Review the captured payment, then retry fulfilment or refund it.",
                    "shipment" => {
                        "Review the provider outcome, then retry or reconcile the shipment."
                    }
                    "return" => "Review the return request or complete its resolution.",
                    _ => continue,
                };
                issues.push(WebshopIssueResponse {
                    key: format!("odoo-{kind}"),
                    category: kind.into(),
                    state: "action_required".into(),
                    count,
                    safe_error_class: None,
                    next_action: next_action.into(),
                    href: odoo_url
                        .as_deref()
                        .zip(action_path)
                        .map(|(url, path)| format!("{url}{path}")),
                    operation_id: None,
                    can_retry: false,
                });
            }
        }
    }
    for operation in snapshot.operation_issues {
        issues.push(WebshopIssueResponse {
            key: format!("operation-{}", operation.id),
            category: "platform".into(),
            state: "failed".into(),
            count: 1,
            safe_error_class: operation.failure_class,
            next_action: "Retry this safe, durable operation.".into(),
            href: None,
            operation_id: Some(operation.id),
            can_retry: true,
        });
    }
    if snapshot.domains.count > 0 {
        issues.push(WebshopIssueResponse {
            key: "domains".into(),
            category: "domain".into(),
            state: "action_required".into(),
            count: snapshot.domains.count,
            safe_error_class: snapshot.domains.failure_class,
            next_action: "Review DNS and TLS evidence, then retry verification.".into(),
            href: Some(format!("/workshops/{workshop_id}/domains")),
            operation_id: snapshot.domains.operation_id,
            can_retry: false,
        });
    }
    if snapshot.email_domains.count > 0 {
        issues.push(WebshopIssueResponse {
            key: "email-domains".into(),
            category: "email_domain".into(),
            state: "action_required".into(),
            count: snapshot.email_domains.count,
            safe_error_class: snapshot.email_domains.failure_class,
            next_action:
                "Review SPF, DKIM and DMARC evidence, then run the sender-domain check again."
                    .into(),
            href: Some(format!("/workshops/{workshop_id}/domains")),
            operation_id: snapshot.email_domains.operation_id,
            can_retry: false,
        });
    }
    if snapshot.delivery_failures > 0 {
        issues.push(WebshopIssueResponse {
            key: "email-delivery".into(),
            category: "email_delivery".into(),
            state: "action_required".into(),
            count: snapshot.delivery_failures,
            safe_error_class: Some("delivery_attention".into()),
            next_action:
                "Correct invalid recipients and review suppressed or deferred transactional mail."
                    .into(),
            href: odoo_url.as_ref().map(|url| format!("{url}/odoo/discuss")),
            operation_id: None,
            can_retry: false,
        });
    }
    let persisted_state = row.map_or("not_started", |value| value.state.as_str());
    let operation_pending = row.is_some_and(|value| {
        matches!(
            value.operation_state.as_deref(),
            Some("pending" | "in_flight" | "awaiting_reconciliation")
        )
    });
    let all_checks_ready = checks.iter().all(|check| check.ready);
    let visible_state = if operation_pending {
        "in_progress"
    } else if matches!(persisted_state, "ready" | "completed")
        && (!all_checks_ready || !issues.is_empty())
    {
        "action_required"
    } else {
        persisted_state
    };
    let version = row.map_or(1, |value| value.version);
    Ok(WebshopDashboardResponse {
        state: visible_state.into(),
        version,
        etag: format!("\"webshop-onboarding-{workshop_id}-v{version}\""),
        operation_id: row.and_then(|value| value.operation_id),
        operation_state: row.and_then(|value| value.operation_state.clone()),
        last_checked_at: row
            .and_then(|value| value.last_checked_at)
            .map(format_api_timestamp)
            .transpose()?,
        completed_at: row
            .and_then(|value| value.completed_at)
            .map(format_api_timestamp)
            .transpose()?,
        checks,
        issues,
        can_manage,
        odoo_url,
    })
}

#[cfg(test)]
mod tests {
    use control_persistence::api_webshop::{
        WebshopAttentionSummary, WebshopCompletionReadiness, WebshopRouteSnapshot,
    };

    use super::*;

    #[test]
    fn missing_observations_are_never_treated_as_ready() {
        let workshop_id = Uuid::new_v4();
        let response = render_dashboard(
            WebshopDashboardSnapshot {
                route: WebshopRouteSnapshot {
                    workshop_slug: "atelier".into(),
                    public_hostname: None,
                    service_health: "failed".into(),
                    module_enabled: true,
                },
                onboarding: None,
                operation_issues: Vec::new(),
                domains: WebshopAttentionSummary {
                    count: 0,
                    operation_id: None,
                    failure_class: None,
                },
                email_domains: WebshopAttentionSummary {
                    count: 0,
                    operation_id: None,
                    failure_class: None,
                },
                delivery_failures: 0,
            },
            workshop_id,
            true,
            None,
        )
        .unwrap();
        let value = serde_json::to_value(response).unwrap();
        let catalog = value["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|check| check["key"] == "catalog")
            .unwrap();
        assert_eq!(catalog["ready"], false);
        assert_eq!(catalog["href"], Value::Null);
    }

    #[test]
    fn completion_requires_every_durable_readiness_fact() {
        let mut readiness = WebshopCompletionReadiness {
            state: "ready".into(),
            observation: json!({"launch_ready": true}),
            odoo_issues: json!([]),
            version: 7,
            platform_ready: true,
            blocking_count: 0,
        };
        assert!(completion_is_ready(&readiness));

        readiness.blocking_count = 1;
        assert!(!completion_is_ready(&readiness));
        readiness.blocking_count = 0;
        readiness.odoo_issues = json!([{"kind":"payment"}]);
        assert!(!completion_is_ready(&readiness));
        readiness.odoo_issues = json!([]);
        readiness.platform_ready = false;
        assert!(!completion_is_ready(&readiness));
        readiness.platform_ready = true;
        readiness.observation = json!({});
        assert!(!completion_is_ready(&readiness));
        readiness.observation = json!({"launch_ready": true});
        readiness.state = "in_progress".into();
        assert!(!completion_is_ready(&readiness));
    }
}
