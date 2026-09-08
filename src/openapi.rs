use serde_json::{Map, Value, json};
use utoipa::OpenApi;

use control_api::contracts::{
    IdentityLinkResponse, ModuleResponse, OperationResponse, OperationRetryResponse,
    RetentionRunCommandResponse,
};
use control_api::platform::{
    CreateLegalHold, CreatePrivacyIncident, CreatePrivacyRequest, CreateRetentionRun,
    PrivacyIncidentAssessment, ReleaseLegalHold,
};

use crate::api::carrier_secrets::{
    CarrierCredentials, CarrierSecretBody, CarrierSecretDeleteResponse, CarrierSecretResponse,
    CarrierTargetResponse,
};
use crate::api::contracts::{
    ApplicationReleaseDetailResponse, ApplicationReleaseResponse, AttentionOperationResponse,
    AuditEventResponse, BackupStatusResponse, CommandInProgressResponse, CountDisabledResponse,
    CountHealthResponse, CountOperationsResponse, DataSubjectExportStatusResponse,
    DatabaseResponse, DuplicateCommandResponse, DuplicateDatabaseResponse, EmailDeliveryResponse,
    EntitlementResponse, ErasureRestoreReplayResponse, IntegrationResponse,
    InvitationAcceptanceResponse, InvitationCreateResponse, InvitationResendResponse,
    InvitationResponse, InvitationValidationResponse, LegalHoldCreateResponse, LegalHoldResponse,
    LegalHoldScopeResponse, MeResponse, MemberDetailResponse, MemberResponse,
    MemberUpdateCommandResponse, ModuleEnableCommandResponse, OperationCommandResponse,
    OwnershipTransferAcceptResponse, OwnershipTransferCreateResponse, OwnershipTransferResponse,
    PlatformMemberResponse, PlatformOperationResponse, PlatformOverviewResponse,
    PlatformReleaseIdentityResponse, PlatformRoleResponse, PlatformServiceInstanceResponse,
    PlatformStatusResponse, PlatformUserResponse, PlatformWorkshopDetailResponse,
    PlatformWorkshopResponse, PrimaryDatabaseResponse, PrivacyDecisionCommandResponse,
    PrivacyIncidentAssessmentResponse, PrivacyIncidentCreateResponse, PrivacyIncidentResponse,
    PrivacyOverviewResponse, PrivacyPlatformStateResponse, PrivacyPolicyVersionResponse,
    PrivacyRequestCommandResponse, PrivacyRequestResponse, ProcessorApprovalResponse,
    ProcessorTaskResponse, QueueStatusResponse, RecoveryPointCommandResponse,
    RecoveryPointResponse, RehearsalStatusResponse, ReleaseAdoptionCommandResponse,
    ReleasePreflightCommandResponse, ReleasedCommandResponse, ReplayResponse,
    RestoreCommandResponse, RetentionRunResponse, RoleGrantCommandResponse,
    RoleRevokeCommandResponse, RuntimeReleaseSlotResponse, ServiceStatusResponse,
    StateCommandResponse, TargetStateResponse, TenantReleaseAdoptionResponse, UsageCounterResponse,
    VersionedOperationCommandResponse, WorkerStatusResponse, WorkshopCreateCommandResponse,
    WorkshopDeletionCommandResponse, WorkshopDeletionResponse, WorkshopRoleSchema,
    WorkshopSummaryResponse,
};
use crate::api::domains::{CustomDomainCreateBody, WebshopDomainResponse};
use crate::api::email_domains::{EmailDomainCreateBody, EmailDomainResponse};
use crate::api::governance::{
    PlatformRoleGrant, PlatformRoleRevoke, PrivacyDecision, ProcessorTaskAcknowledgement,
};
use crate::api::smtp::{WebshopSmtpBody, WebshopSmtpResponse};
use crate::api::webshop::{
    WebshopCheckResponse, WebshopDashboardResponse, WebshopIssueResponse,
    WebshopOnboardingCommandResponse,
};
use crate::api::{
    AdoptReleaseBody, CreateWorkshop, DeleteWorkshopBody, InvitationTokenBody, InviteBody,
    RoleBody, TransferBody,
};
use control_api::recovery::{DuplicateBody, RecoveryPointBody, RestoreBody};

#[derive(OpenApi)]
#[openapi(components(schemas(
    MeResponse,
    WorkshopRoleSchema,
    WorkshopSummaryResponse,
    TargetStateResponse,
    MemberResponse,
    MemberDetailResponse,
    IntegrationResponse,
    InvitationResponse,
    OwnershipTransferResponse,
    ModuleResponse,
    PrimaryDatabaseResponse,
    DuplicateDatabaseResponse,
    RecoveryPointResponse,
    DatabaseResponse,
    OperationResponse,
    ApplicationReleaseResponse,
    PrivacyRequestResponse,
    DataSubjectExportStatusResponse,
    PlatformOperationResponse,
    PlatformUserResponse,
    PlatformReleaseIdentityResponse,
    QueueStatusResponse,
    ServiceStatusResponse,
    BackupStatusResponse,
    RehearsalStatusResponse,
    WorkerStatusResponse,
    PlatformStatusResponse,
    PlatformRoleResponse,
    EmailDeliveryResponse,
    AuditEventResponse,
    CountHealthResponse,
    CountDisabledResponse,
    CountOperationsResponse,
    AttentionOperationResponse,
    PlatformOverviewResponse,
    PlatformWorkshopResponse,
    RuntimeReleaseSlotResponse,
    ApplicationReleaseDetailResponse,
    TenantReleaseAdoptionResponse,
    PrivacyPlatformStateResponse,
    PrivacyPolicyVersionResponse,
    ProcessorApprovalResponse,
    RetentionRunResponse,
    PrivacyIncidentResponse,
    ProcessorTaskResponse,
    LegalHoldScopeResponse,
    LegalHoldResponse,
    ErasureRestoreReplayResponse,
    PrivacyOverviewResponse,
    PlatformMemberResponse,
    PlatformServiceInstanceResponse,
    EntitlementResponse,
    UsageCounterResponse,
    WorkshopDeletionResponse,
    PlatformWorkshopDetailResponse,
    RetentionRunCommandResponse,
    CommandInProgressResponse,
    ReplayResponse,
    OperationCommandResponse,
    VersionedOperationCommandResponse,
    RoleGrantCommandResponse,
    RoleRevokeCommandResponse,
    PrivacyRequestCommandResponse,
    PrivacyDecisionCommandResponse,
    StateCommandResponse,
    PrivacyIncidentCreateResponse,
    PrivacyIncidentAssessmentResponse,
    LegalHoldCreateResponse,
    ReleasedCommandResponse,
    WorkshopDeletionCommandResponse,
    ReleasePreflightCommandResponse,
    ReleaseAdoptionCommandResponse,
    IdentityLinkResponse,
    WorkshopCreateCommandResponse,
    InvitationCreateResponse,
    InvitationResendResponse,
    InvitationValidationResponse,
    InvitationAcceptanceResponse,
    MemberUpdateCommandResponse,
    OwnershipTransferCreateResponse,
    OwnershipTransferAcceptResponse,
    ModuleEnableCommandResponse,
    RecoveryPointCommandResponse,
    RestoreCommandResponse,
    DuplicateCommandResponse,
    OperationRetryResponse,
    DeleteWorkshopBody,
    AdoptReleaseBody,
    CreateWorkshop,
    InviteBody,
    InvitationTokenBody,
    RoleBody,
    TransferBody,
    RecoveryPointBody,
    RestoreBody,
    DuplicateBody,
    PlatformRoleGrant,
    PlatformRoleRevoke,
    CreatePrivacyRequest,
    CreateRetentionRun,
    PrivacyDecision,
    ProcessorTaskAcknowledgement,
    CreatePrivacyIncident,
    PrivacyIncidentAssessment,
    CreateLegalHold,
    ReleaseLegalHold,
    CarrierCredentials,
    CarrierSecretBody,
    CarrierSecretDeleteResponse,
    CarrierSecretResponse,
    CarrierTargetResponse,
    CustomDomainCreateBody,
    WebshopDomainResponse,
    EmailDomainCreateBody,
    EmailDomainResponse,
    WebshopSmtpBody,
    WebshopSmtpResponse,
    WebshopCheckResponse,
    WebshopIssueResponse,
    WebshopDashboardResponse,
    WebshopOnboardingCommandResponse
)))]
struct PublicSchemas;

/// The public contract is emitted from the executable so deployments and
/// generated clients can inspect the exact route release they are running.
pub fn document() -> Value {
    let schemas = serde_json::to_value(PublicSchemas::openapi()).expect("serialize typed schemas")
        ["components"]["schemas"]
        .as_object()
        .expect("typed schemas")
        .clone();
    control_api::openapi::document(crate::api::routes::specs(), schemas)
}

fn typescript_type(schema: &Value) -> String {
    if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
        return reference.rsplit('/').next().unwrap_or("unknown").to_owned();
    }
    if let Some(values) = schema.get("enum").and_then(Value::as_array) {
        return values
            .iter()
            .map(|value| serde_json::to_string(value).expect("serialize enum value"))
            .collect::<Vec<_>>()
            .join(" | ");
    }
    if let Some(variants) = schema
        .get("oneOf")
        .or_else(|| schema.get("anyOf"))
        .and_then(Value::as_array)
    {
        return variants
            .iter()
            .map(typescript_type)
            .collect::<Vec<_>>()
            .join(" | ");
    }
    if let Some(types) = schema.get("type").and_then(Value::as_array) {
        return types
            .iter()
            .map(|kind| typescript_type(&json!({"type":kind})))
            .collect::<Vec<_>>()
            .join(" | ");
    }
    match schema.get("type").and_then(Value::as_str) {
        Some("string") => "string".into(),
        Some("integer" | "number") => "number".into(),
        Some("boolean") => "boolean".into(),
        Some("null") => "null".into(),
        Some("array") => format!(
            "Array<{}>",
            typescript_type(schema.get("items").unwrap_or(&Value::Null))
        ),
        Some("object") => {
            let properties = schema
                .get("properties")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            if properties.is_empty() {
                return match schema.get("additionalProperties") {
                    Some(Value::Object(additional)) => format!(
                        "Record<string, {}>",
                        typescript_type(&Value::Object(additional.clone()))
                    ),
                    _ => "Record<string, unknown>".into(),
                };
            }
            let required = schema
                .get("required")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect::<std::collections::HashSet<_>>();
            let fields = properties
                .iter()
                .map(|(name, value)| {
                    format!(
                        "{}{}: {}",
                        name,
                        if required.contains(name.as_str()) {
                            ""
                        } else {
                            "?"
                        },
                        typescript_type(value)
                    )
                })
                .collect::<Vec<_>>()
                .join("; ");
            format!("{{ {fields} }}")
        }
        _ => "unknown".into(),
    }
}

pub fn typescript_client() -> String {
    let contract = document();
    let mut operations = Map::new();
    for (path, item) in contract["paths"].as_object().expect("OpenAPI paths") {
        for (method, operation) in item.as_object().expect("OpenAPI path item") {
            let parameters = operation["parameters"]
                .as_array()
                .expect("operation parameters");
            let header = |name: &str| {
                parameters.iter().any(|parameter| {
                    parameter["in"] == "header"
                        && parameter["name"] == name
                        && parameter["required"] == true
                })
            };
            let path_parameters = parameters
                .iter()
                .filter(|parameter| parameter["in"] == "path")
                .filter_map(|parameter| parameter["name"].as_str())
                .collect::<Vec<_>>();
            operations.insert(
                operation["operationId"]
                    .as_str()
                    .expect("operation ID")
                    .into(),
                json!({
                    "method":method.to_ascii_uppercase(),
                    "path":path,
                    "pathParameters":path_parameters,
                    "requiresIdempotencyKey":header("Idempotency-Key"),
                    "requiresIfMatch":header("If-Match")
                }),
            );
        }
    }
    let serialized = serde_json::to_string_pretty(&operations).expect("serialize operations");
    let schema_types = contract["components"]["schemas"]
        .as_object()
        .expect("component schemas")
        .iter()
        .filter(|(name, _)| name.as_str() != "Error")
        .map(|(name, schema)| format!("export type {name} = {};", typescript_type(schema)))
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "// Generated by control-openapi. Do not edit by hand.\n\
export interface ControlApiError {{ error: string; message?: string }}\n\
{schema_types}\n\
export const controlApiOperations = {serialized} as const;\n\
export type ControlApiOperationId = keyof typeof controlApiOperations;\n\
export interface ControlApiCallOptions {{\n\
  path?: Record<string, string>;\n\
  query?: Record<string, string | number | boolean | undefined>;\n\
  body?: unknown;\n\
  idempotencyKey?: string;\n\
  ifMatch?: string;\n\
  signal?: AbortSignal;\n\
}}\n\
export async function callControlApi<T = unknown>(baseUrl: string, bearerToken: string, operationId: ControlApiOperationId, options: ControlApiCallOptions = {{}}): Promise<T> {{\n\
  const operation = controlApiOperations[operationId];\n\
  let path: string = operation.path;\n\
  for (const name of operation.pathParameters) {{\n\
    const value = options.path?.[name];\n\
    if (!value) throw new Error(`Missing path parameter ${{name}}`);\n\
    path = path.replace(`{{${{name}}}}`, encodeURIComponent(value));\n\
  }}\n\
  if (operation.requiresIdempotencyKey && !options.idempotencyKey) throw new Error('Idempotency-Key is required');\n\
  if (operation.requiresIfMatch && !options.ifMatch) throw new Error('If-Match is required');\n\
  const url = new URL(path, baseUrl || window.location.origin);\n\
  for (const [name, value] of Object.entries(options.query ?? {{}})) if (value !== undefined) url.searchParams.set(name, String(value));\n\
  const response = await fetch(url, {{method: operation.method, signal: options.signal, headers: {{authorization: `Bearer ${{bearerToken}}`, 'content-type': 'application/json', ...(options.idempotencyKey ? {{'idempotency-key': options.idempotencyKey}} : {{}}), ...(options.ifMatch ? {{'if-match': options.ifMatch}} : {{}})}}, ...(options.body === undefined ? {{}} : {{body: JSON.stringify(options.body)}})}});\n\
  if (response.status === 204) return undefined as T;\n\
  const value: unknown = await response.json().catch(() => ({{error: 'invalid_response'}}));\n\
  if (!response.ok) {{ const error = value as ControlApiError; throw new Error(error.message ?? error.error ?? `Request failed (${{response.status}})`); }}\n\
  return value as T;\n\
}}\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn workshop_role_schema_preserves_the_domain_wire_values() {
        assert_eq!(
            document()["components"]["schemas"]["WorkshopRole"]["enum"],
            json!(["viewer", "artisan", "accountant", "studio_manager", "owner"])
        );
    }

    #[test]
    fn contract_uses_the_handler_owned_route_registrations() {
        let router_operations = crate::api::routes::specs()
            .into_iter()
            .map(|route| (route.path.to_owned(), route.method.to_owned()))
            .collect::<BTreeSet<_>>();
        let document = document();
        let contract_operations = document["paths"]
            .as_object()
            .unwrap()
            .iter()
            .flat_map(|(path, item)| {
                item.as_object()
                    .unwrap()
                    .keys()
                    .map(move |method| (path.clone(), method.clone()))
            })
            .collect::<BTreeSet<_>>();
        assert_eq!(contract_operations, router_operations);
    }

    #[test]
    fn route_access_drives_openapi_security() {
        let contract = document();
        for route in crate::api::routes::specs() {
            let actual = &contract["paths"][route.path][route.method]["security"];
            let expected = match route.access.security_scheme() {
                None => json!([]),
                Some(scheme) => json!([{scheme: []}]),
            };
            assert_eq!(
                actual, &expected,
                "{} {} has security metadata inconsistent with its route access policy",
                route.method, route.path
            );
        }
    }

    #[test]
    fn operation_ids_and_command_headers_are_machine_readable() {
        let contract = document();
        let mut operation_ids = BTreeSet::new();
        for item in contract["paths"].as_object().unwrap().values() {
            for operation in item.as_object().unwrap().values() {
                let operation_id = operation["operationId"].as_str().unwrap();
                assert!(
                    operation_ids.insert(operation_id),
                    "duplicate {operation_id}"
                );
            }
        }
        let adoption = &contract["paths"]["/v1/platform/releases/{id}/adopt"]["post"];
        let names = adoption["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|parameter| parameter["name"].as_str())
            .collect::<BTreeSet<_>>();
        assert!(names.contains("id"));
        assert!(names.contains("Idempotency-Key"));
        assert!(names.contains("If-Match"));
        assert_eq!(
            adoption["responses"]["503"]["$ref"],
            "#/components/responses/PrivacyGateError"
        );

        let identity_link = &contract["paths"]["/v1/identity/link"]["post"];
        let identity_command_key = identity_link["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .find(|parameter| parameter["name"] == "Idempotency-Key")
            .expect("identity linking must document centralized command admission");
        assert_eq!(
            identity_command_key["required"], false,
            "persistent identity linking must use centralized command admission"
        );
        for status in ["200", "201"] {
            assert_eq!(
                identity_link["responses"][status]["content"]["application/json"]["schema"]["$ref"],
                "#/components/schemas/IdentityLinkResponse"
            );
        }
        assert_eq!(
            identity_link["responses"]["202"]["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/CommandInProgressResponse"
        );
        assert!(!identity_link.to_string().contains("ReplayResponse"));

        let member_read = &contract["paths"]["/v1/workshops/{id}/members/{user_id}"]["get"];
        assert!(
            member_read["parameters"]
                .as_array()
                .unwrap()
                .iter()
                .all(|parameter| parameter["name"] != "If-Match")
        );
    }

    #[test]
    fn success_responses_match_executable_statuses() {
        let contract = document();
        let statuses = |path: &str, method: &str| {
            contract["paths"][path][method]["responses"]
                .as_object()
                .unwrap()
                .keys()
                .filter(|status| status.starts_with('2'))
                .cloned()
                .collect::<BTreeSet<_>>()
        };
        assert_eq!(statuses("/v1/me", "get"), BTreeSet::from(["200".into()]));
        assert_eq!(
            statuses("/v1/identity/link", "post"),
            BTreeSet::from(["200".into(), "201".into(), "202".into()])
        );
        assert_eq!(
            statuses("/v1/invitations/{id}", "delete"),
            BTreeSet::from(["202".into(), "204".into()])
        );
        assert!(statuses("/v1/platform/releases/{id}/retry-failed-tenants", "post").is_empty());
        let serialized = serde_json::to_string(&contract).unwrap();
        assert!(!serialized.contains("Reserved compatibility response"));
    }

    #[test]
    fn generated_client_contains_authoritative_public_response_types() {
        let client = typescript_client();
        for name in [
            "MeResponse",
            "WorkshopSummaryResponse",
            "MemberResponse",
            "IntegrationResponse",
            "OperationResponse",
            "TargetStateResponse",
            "WorkshopRole",
            "ApplicationReleaseResponse",
            "PrivacyRequestResponse",
            "PlatformOperationResponse",
            "PlatformUserResponse",
            "PlatformStatusResponse",
        ] {
            assert!(
                client.contains(&format!("export type {name} =")),
                "missing generated type {name}"
            );
        }
        assert!(client.contains("newest_verified_backup?: null | BackupStatusResponse"));
        assert!(client.contains(
            r#""postV1IdentityLink": {
    "method": "POST",
    "path": "/v1/identity/link",
    "pathParameters": [],
    "requiresIdempotencyKey": false"#
        ));
    }

    #[test]
    fn request_bodies_match_handler_deserialization() {
        let contract = document();
        let invitation =
            &contract["paths"]["/v1/workshops/{id}/invitations"]["post"]["requestBody"];
        assert_eq!(invitation["required"], true);
        assert_eq!(
            invitation["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/InviteBody"
        );
        assert!(
            contract["paths"]["/v1/invitations/{id}/resend"]["post"]
                .get("requestBody")
                .is_none(),
            "bodyless commands must not advertise a generic JSON body"
        );
        assert!(
            contract["paths"]["/v1/platform/releases/{id}/preflight"]["post"]
                .get("requestBody")
                .is_none()
        );
    }

    #[test]
    fn mutation_success_responses_are_never_untyped_objects() {
        let contract = document();
        for (path, item) in contract["paths"].as_object().unwrap() {
            for (method, operation) in item.as_object().unwrap() {
                if method == "get" {
                    continue;
                }
                for (status, response) in operation["responses"].as_object().unwrap() {
                    if !status.starts_with('2') {
                        continue;
                    }
                    for media in response["content"]
                        .as_object()
                        .into_iter()
                        .flat_map(|content| content.values())
                    {
                        assert_ne!(
                            media["schema"]["additionalProperties"], true,
                            "untyped success response for {method} {path} ({status})"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn contract_contains_every_required_members_route() {
        let value = document();
        for path in [
            "/v1/me",
            "/v1/workshops/{id}/members",
            "/v1/workshops/{id}/invitations",
            "/v1/invitations/accept",
            "/v1/operations/{id}/retry",
            "/v1/workshops/{id}/database",
            "/v1/workshops/{id}/database/restores",
        ] {
            assert!(value["paths"].get(path).is_some(), "missing {path}")
        }
    }

    #[test]
    fn contract_contains_operator_observability_and_repair_routes() {
        let value = document();
        for path in [
            "/v1/platform/overview",
            "/v1/platform/workshops",
            "/v1/platform/workshops/{id}",
            "/v1/platform/workshops/{id}/reconcile",
            "/v1/platform/workshops/{id}/deletion",
            "/v1/platform/operations",
            "/v1/platform/users",
            "/v1/platform/status",
            "/v1/platform/releases",
            "/v1/platform/releases/{id}/adopt",
            "/v1/platform/email-deliveries",
            "/v1/platform/audit-events",
            "/v1/platform/roles",
            "/v1/platform/privacy",
            "/v1/platform/privacy/requests",
            "/v1/platform/privacy/requests/{id}/decision",
            "/v1/platform/privacy/processor-tasks/{id}/acknowledge",
            "/v1/platform/privacy/incidents",
            "/v1/platform/privacy/incidents/{id}/assessment",
            "/v1/platform/privacy/legal-holds",
            "/v1/platform/privacy/legal-holds/{id}/release",
        ] {
            assert!(value["paths"].get(path).is_some(), "missing {path}")
        }
    }
}
