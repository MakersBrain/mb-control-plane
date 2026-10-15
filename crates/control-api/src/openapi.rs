//! Stable transformation from executable route metadata to the public OpenAPI document.

use serde_json::{Map, Value, json};

use crate::router::{PublicRouteSpec, operation_id, success_statuses};

/// Builds the public OpenAPI document from executable route metadata and
/// handler-owned schema registrations supplied by the composition root.
#[must_use]
pub fn document(
    routes: impl IntoIterator<Item = PublicRouteSpec>,
    mut schemas: Map<String, Value>,
) -> Value {
    let no_idempotency = [
        ("/v1/identity/link", "post"),
        ("/v1/privacy/requests/{id}/export", "post"),
        ("/v1/invitations/validate", "post"),
        (
            "/v1/workshops/{id}/database/backups/{recovery_id}/download",
            "post",
        ),
    ];
    let versioned_mutations = [
        "/v1/platform/workshops/{id}/deletion",
        "/v1/platform/releases/{id}/preflight",
        "/v1/platform/releases/{id}/adopt",
        "/v1/platform/releases/{id}/retry-failed-tenants",
        "/v1/platform/roles/{id}",
        "/v1/platform/privacy/requests/{id}/decision",
        "/v1/platform/privacy/processor-tasks/{id}/acknowledge",
        "/v1/platform/privacy/incidents/{id}/assessment",
        "/v1/platform/privacy/legal-holds/{id}/release",
        "/v1/workshops/{id}/members/{user_id}",
        "/v1/workshops/{id}/ownership-transfers",
        "/v1/ownership-transfers/{id}/accept",
        "/v1/workshops/{id}/modules/{module_key}/enable",
        "/v1/workshops/{id}/domains/{domain_id}/canonical",
        "/v1/workshops/{id}/domains/{domain_id}",
        "/v1/workshops/{id}/webshop/onboarding/refresh",
        "/v1/workshops/{id}/webshop/onboarding/complete",
        "/v1/workshops/{id}/webshop/deactivate",
    ];
    let mut paths = Map::new();
    let typed = |name: &str| json!({"$ref":format!("#/components/schemas/{name}")});
    let command = |name: &str| {
        json!({"oneOf":[
            {"$ref":format!("#/components/schemas/{name}")},
            {"$ref":"#/components/schemas/CommandInProgressResponse"},
            {"$ref":"#/components/schemas/ReplayResponse"}
        ]})
    };
    for route in routes {
        let path = route.path;
        let method = route.method;
        let security_scheme = route.access.security_scheme();
        let item = paths
            .entry(path)
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object_mut()
            .expect("path item");
        let mut parameters = path
            .split('/')
            .filter_map(|part| {
                part.strip_prefix('{')
                    .and_then(|part| part.strip_suffix('}'))
            })
            .map(|name| {
                let schema = if path == "/v1/platform/release-builds/{id}/import" {
                    json!({"type":"integer","format":"int64","minimum":1})
                } else if (name == "id" || name.ends_with("_id"))
                    && !path.starts_with("/v1/platform/releases/")
                {
                    json!({"type":"string","format":"uuid"})
                } else {
                    json!({"type":"string"})
                };
                json!({"name":name,"in":"path","required":true,"schema":schema})
            })
            .collect::<Vec<_>>();
        match (path, method) {
            ("/v1/platform/operations", "get") => {
                parameters.extend([
                    json!({"name":"state","in":"query","required":false,"schema":{"type":"string"}}),
                    json!({"name":"workshop_id","in":"query","required":false,"schema":{"type":"string","format":"uuid"}}),
                    json!({"name":"limit","in":"query","required":false,"schema":{"type":"integer","format":"int64","minimum":1,"maximum":200}}),
                ]);
            }
            ("/v1/platform/audit-events", "get") => {
                parameters.push(json!({"name":"limit","in":"query","required":false,"schema":{"type":"integer","format":"int64","minimum":1,"maximum":200}}));
            }
            _ => {}
        }
        if method != "get" && !no_idempotency.contains(&(path, method)) {
            parameters.push(json!({"name":"Idempotency-Key","in":"header","required":true,"description":"Bounded command key. Identical semantic requests replay the stored result; reuse with another request returns 409.","schema":{"type":"string","minLength":1,"maxLength":255}}));
        }
        if (path, method) == ("/v1/identity/link", "post") {
            parameters.push(json!({"name":"Idempotency-Key","in":"header","required":false,"description":"Optional v1-compatible command key. If omitted, the server uses the stable identity-link key; identical requests still replay the stored result.","schema":{"type":"string","minLength":1,"maxLength":255}}));
        }
        if method != "get" && versioned_mutations.contains(&path) {
            parameters.push(json!({"name":"If-Match","in":"header","required":true,"description":"Exact strong resource ETag. Stale versions return 412.","schema":{"type":"string"}}));
        }
        let tag = if path.starts_with("/v1/platform/privacy") || path.starts_with("/v1/privacy") {
            "privacy"
        } else if path.starts_with("/v1/platform/releases") {
            "releases"
        } else if path.starts_with("/v1/platform") {
            "platform"
        } else if path.contains("invitations") {
            "invitations"
        } else if path.contains("database") {
            "recovery"
        } else {
            "workshops"
        };
        let security = match security_scheme {
            None => json!([]),
            Some(scheme) => json!([{scheme: []}]),
        };
        let success_schema = match (path, method) {
            ("/v1/me", "get") => json!({"$ref":"#/components/schemas/MeResponse"}),
            ("/v1/workshops", "get") => {
                json!({"type":"array","items":{"$ref":"#/components/schemas/WorkshopSummaryResponse"}})
            }
            ("/v1/workshops/{id}", "get") => {
                json!({"$ref":"#/components/schemas/WorkshopSummaryResponse"})
            }
            ("/v1/workshops/{id}/members", "get") => {
                json!({"type":"array","items":{"$ref":"#/components/schemas/MemberResponse"}})
            }
            ("/v1/workshops/{id}/members/{user_id}", "get") => {
                json!({"$ref":"#/components/schemas/MemberDetailResponse"})
            }
            ("/v1/workshops/{id}/integrations", "get") => {
                json!({"type":"array","items":{"$ref":"#/components/schemas/IntegrationResponse"}})
            }
            ("/v1/workshops/{id}/invitations", "get") => {
                json!({"type":"array","items":{"$ref":"#/components/schemas/InvitationResponse"}})
            }
            ("/v1/workshops/{id}/ownership-transfers", "get") => {
                json!({"type":"array","items":{"$ref":"#/components/schemas/OwnershipTransferResponse"}})
            }
            ("/v1/workshops/{id}/modules", "get") => {
                json!({"type":"array","items":{"$ref":"#/components/schemas/ModuleResponse"}})
            }
            ("/v1/workshops/{id}/webshop", "get")
            | ("/v1/platform/workshops/{id}/webshop", "get") => typed("WebshopDashboardResponse"),
            ("/v1/workshops/{id}/webshop/onboarding/refresh", "post")
            | ("/v1/workshops/{id}/webshop/onboarding/complete", "post") => {
                command("WebshopOnboardingCommandResponse")
            }
            ("/v1/workshops/{id}/webshop/deactivate", "post") => {
                command("ModuleEnableCommandResponse")
            }
            ("/v1/workshops/{id}/carrier-secrets", "get") => {
                json!({"type":"array","items":{"$ref":"#/components/schemas/CarrierSecretResponse"}})
            }
            ("/v1/workshops/{id}/carrier-targets", "get") => {
                json!({"type":"array","items":{"$ref":"#/components/schemas/CarrierTargetResponse"}})
            }
            ("/v1/workshops/{id}/domains", "get") => {
                json!({"type":"array","items":{"$ref":"#/components/schemas/WebshopDomainResponse"}})
            }
            ("/v1/workshops/{id}/domains", "post") => command("WebshopDomainResponse"),
            ("/v1/workshops/{id}/domains/{domain_id}/verify", "post") => {
                command("WebshopDomainResponse")
            }
            ("/v1/workshops/{id}/domains/{domain_id}/canonical", "post") => {
                command("WebshopDomainResponse")
            }
            ("/v1/workshops/{id}/domains/{domain_id}", "delete") => {
                command("WebshopDomainResponse")
            }
            ("/v1/workshops/{id}/email-domains", "get") => {
                json!({"type":"array","items":{"$ref":"#/components/schemas/EmailDomainResponse"}})
            }
            ("/v1/workshops/{id}/email-domains", "post") => command("EmailDomainResponse"),
            ("/v1/workshops/{id}/email-domains/{domain_id}/check", "post")
            | ("/v1/workshops/{id}/email-domains/{domain_id}", "delete") => {
                command("OperationCommandResponse")
            }
            ("/v1/workshops/{id}/email/smtp", "get")
            | ("/v1/workshops/{id}/email/smtp", "post")
            | ("/v1/workshops/{id}/email/smtp", "delete") => typed("WebshopSmtpResponse"),
            ("/v1/workshops/{id}/carrier-secrets", "post") => command("CarrierSecretResponse"),
            ("/v1/workshops/{id}/carrier-secrets/{secret_id}", "delete") => {
                command("CarrierSecretDeleteResponse")
            }
            ("/v1/workshops/{id}/database", "get") => {
                json!({"$ref":"#/components/schemas/DatabaseResponse"})
            }
            ("/v1/operations/{id}", "get") => {
                json!({"$ref":"#/components/schemas/OperationResponse"})
            }
            ("/v1/platform/release-builds/{id}/import", "post") => {
                typed("ReleasePublicationResponse")
            }
            ("/v1/platform/release-builds", "get") => typed("CiBuildsResponse"),
            ("/v1/platform/release-builds", "post") => typed("CiBuildRequestResponse"),
            ("/v1/platform/local-release-builds", "get") => typed("LocalReleaseBuildList"),
            ("/v1/platform/local-release-builds", "post") => typed("LocalReleaseBuild"),
            ("/v1/platform/releases", "get") => {
                json!({"type":"array","items":{"$ref":"#/components/schemas/ApplicationReleaseResponse"}})
            }
            ("/v1/privacy/requests", "get") | ("/v1/platform/privacy/requests", "get") => {
                json!({"type":"array","items":{"$ref":"#/components/schemas/PrivacyRequestResponse"}})
            }
            ("/v1/privacy/requests/{id}", "get") => {
                json!({"$ref":"#/components/schemas/PrivacyRequestResponse"})
            }
            ("/v1/platform/operations", "get") => {
                json!({"type":"array","items":{"$ref":"#/components/schemas/PlatformOperationResponse"}})
            }
            ("/v1/platform/users", "get") => {
                json!({"type":"array","items":{"$ref":"#/components/schemas/PlatformUserResponse"}})
            }
            ("/v1/platform/status", "get") => {
                json!({"$ref":"#/components/schemas/PlatformStatusResponse"})
            }
            ("/v1/platform/roles", "get") => {
                json!({"type":"array","items":{"$ref":"#/components/schemas/PlatformRoleResponse"}})
            }
            ("/v1/platform/email-deliveries", "get") => {
                json!({"type":"array","items":{"$ref":"#/components/schemas/EmailDeliveryResponse"}})
            }
            ("/v1/platform/audit-events", "get") => {
                json!({"type":"array","items":{"$ref":"#/components/schemas/AuditEventResponse"}})
            }
            ("/v1/platform/overview", "get") => {
                json!({"$ref":"#/components/schemas/PlatformOverviewResponse"})
            }
            ("/v1/platform/workshops", "get") => {
                json!({"type":"array","items":{"$ref":"#/components/schemas/PlatformWorkshopResponse"}})
            }
            ("/v1/platform/workshops/{id}", "get") => {
                json!({"$ref":"#/components/schemas/PlatformWorkshopDetailResponse"})
            }
            ("/v1/platform/releases/{id}", "get") => {
                json!({"$ref":"#/components/schemas/ApplicationReleaseDetailResponse"})
            }
            ("/v1/platform/releases/{id}/tenants", "get") => {
                json!({"type":"array","items":{"$ref":"#/components/schemas/TenantReleaseAdoptionResponse"}})
            }
            ("/v1/platform/privacy", "get") => {
                json!({"$ref":"#/components/schemas/PrivacyOverviewResponse"})
            }
            ("/v1/platform/privacy/retention-runs", "post") => {
                command("RetentionRunCommandResponse")
            }
            ("/v1/platform/workshops/{id}/deletion", "post") => {
                command("WorkshopDeletionCommandResponse")
            }
            ("/v1/platform/workshops/{id}/reconcile", "post") => {
                command("OperationCommandResponse")
            }
            ("/v1/platform/releases/{id}/preflight", "post") => {
                command("ReleasePreflightCommandResponse")
            }
            ("/v1/platform/releases/{id}/adopt", "post") => {
                command("ReleaseAdoptionCommandResponse")
            }
            ("/v1/platform/roles", "post") => command("RoleGrantCommandResponse"),
            ("/v1/platform/roles/{id}", "delete") => command("RoleRevokeCommandResponse"),
            ("/v1/platform/privacy/requests/{id}/decision", "post") => {
                command("PrivacyDecisionCommandResponse")
            }
            ("/v1/platform/privacy/processor-tasks/{id}/acknowledge", "post") => {
                command("StateCommandResponse")
            }
            ("/v1/platform/privacy/incidents", "post") => command("PrivacyIncidentCreateResponse"),
            ("/v1/platform/privacy/incidents/{id}/assessment", "post") => {
                command("PrivacyIncidentAssessmentResponse")
            }
            ("/v1/platform/privacy/legal-holds", "post") => command("LegalHoldCreateResponse"),
            ("/v1/platform/privacy/legal-holds/{id}/release", "post") => {
                command("ReleasedCommandResponse")
            }
            ("/v1/privacy/requests", "post") => command("PrivacyRequestCommandResponse"),
            ("/v1/identity/link", "post") => typed("IdentityLinkResponse"),
            ("/v1/workshops", "post") => command("WorkshopCreateCommandResponse"),
            ("/v1/workshops/{id}/invitations", "post") => command("InvitationCreateResponse"),
            ("/v1/invitations/{id}/resend", "post") => command("InvitationResendResponse"),
            ("/v1/invitations/validate", "post") => typed("InvitationValidationResponse"),
            ("/v1/invitations/accept", "post") => command("InvitationAcceptanceResponse"),
            ("/v1/workshops/{id}/members/{user_id}", "patch") => {
                command("MemberUpdateCommandResponse")
            }
            ("/v1/workshops/{id}/members/{user_id}", "delete") => {
                command("VersionedOperationCommandResponse")
            }
            ("/v1/workshops/{id}/ownership-transfers", "post") => {
                command("OwnershipTransferCreateResponse")
            }
            ("/v1/ownership-transfers/{id}/accept", "post") => {
                command("OwnershipTransferAcceptResponse")
            }
            ("/v1/workshops/{id}/modules/{module_key}/enable", "post") => {
                command("ModuleEnableCommandResponse")
            }
            ("/v1/workshops/{id}/database/snapshots", "post")
            | ("/v1/workshops/{id}/database/backups", "post") => {
                command("RecoveryPointCommandResponse")
            }
            ("/v1/workshops/{id}/database/restores", "post") => command("RestoreCommandResponse"),
            ("/v1/workshops/{id}/database/duplicates", "post") => {
                command("DuplicateCommandResponse")
            }
            ("/v1/operations/{id}/retry", "post") => command("OperationRetryResponse"),
            ("/v1/invitations/{id}", "delete")
            | ("/v1/platform/releases/{id}/retry-failed-tenants", "post") => {
                json!({"type":"null"})
            }
            ("/v1/privacy/requests/{id}/export", "post")
            | ("/v1/workshops/{id}/database/backups/{recovery_id}/download", "post") => {
                json!({"type":"string","format":"binary"})
            }
            _ => json!({"type":"object","additionalProperties":true}),
        };
        let request_schema = match (path, method) {
            ("/v1/platform/release-builds", "post") => Some("BuildRequest"),
            ("/v1/platform/local-release-builds", "post") => Some("LocalReleaseBuildRequest"),
            ("/v1/platform/workshops/{id}/deletion", "post") => Some("DeleteWorkshopBody"),
            ("/v1/platform/releases/{id}/adopt", "post") => Some("AdoptReleaseBody"),
            ("/v1/platform/roles", "post") => Some("PlatformRoleGrant"),
            ("/v1/platform/roles/{id}", "delete") => Some("PlatformRoleRevoke"),
            ("/v1/platform/privacy/retention-runs", "post") => Some("CreateRetentionRun"),
            ("/v1/platform/privacy/requests/{id}/decision", "post") => Some("PrivacyDecision"),
            ("/v1/platform/privacy/processor-tasks/{id}/acknowledge", "post") => {
                Some("ProcessorTaskAcknowledgement")
            }
            ("/v1/platform/privacy/incidents", "post") => Some("CreatePrivacyIncident"),
            ("/v1/platform/privacy/incidents/{id}/assessment", "post") => {
                Some("PrivacyIncidentAssessment")
            }
            ("/v1/platform/privacy/legal-holds", "post") => Some("CreateLegalHold"),
            ("/v1/platform/privacy/legal-holds/{id}/release", "post") => Some("ReleaseLegalHold"),
            ("/v1/privacy/requests", "post") => Some("CreatePrivacyRequest"),
            ("/v1/workshops", "post") => Some("CreateWorkshop"),
            ("/v1/workshops/{id}/invitations", "post") => Some("InviteBody"),
            ("/v1/invitations/validate", "post") | ("/v1/invitations/accept", "post") => {
                Some("InvitationTokenBody")
            }
            ("/v1/workshops/{id}/members/{user_id}", "patch") => Some("RoleBody"),
            ("/v1/workshops/{id}/ownership-transfers", "post") => Some("TransferBody"),
            ("/v1/workshops/{id}/database/snapshots", "post")
            | ("/v1/workshops/{id}/database/backups", "post") => Some("RecoveryPointBody"),
            ("/v1/workshops/{id}/database/restores", "post") => Some("RestoreBody"),
            ("/v1/workshops/{id}/database/duplicates", "post") => Some("DuplicateBody"),
            ("/v1/workshops/{id}/carrier-secrets", "post") => Some("CarrierSecretBody"),
            ("/v1/workshops/{id}/domains", "post") => Some("CustomDomainCreateBody"),
            ("/v1/workshops/{id}/email-domains", "post") => Some("EmailDomainCreateBody"),
            ("/v1/workshops/{id}/email/smtp", "post") => Some("WebshopSmtpBody"),
            _ => None,
        };
        let mut responses = json!({
            "400":{"$ref":"#/components/responses/ValidationError"},
            "401":{"$ref":"#/components/responses/AuthenticationError"},
            "403":{"$ref":"#/components/responses/AuthorityError"},
            "409":{"$ref":"#/components/responses/ConflictError"},
            "410":{"$ref":"#/components/responses/GoneError"},
            "412":{"$ref":"#/components/responses/StaleWriteError"},
            "428":{"$ref":"#/components/responses/PreconditionError"},
            "503":{"$ref":"#/components/responses/PrivacyGateError"}
        });
        for status in success_statuses(path, method) {
            let response = match (*status, path, method) {
                ("202" | "204", "/v1/invitations/{id}", "delete") => {
                    json!({"description":"Successful response with no content"})
                }
                (
                    "200",
                    "/v1/privacy/requests/{id}/export"
                    | "/v1/workshops/{id}/database/backups/{recovery_id}/download",
                    "post",
                ) => {
                    json!({"description":"Successful binary response","content":{"application/octet-stream":{"schema":{"type":"string","format":"binary"}}}})
                }
                ("202", "/v1/identity/link", "post") => {
                    json!({"description":"Identity link is in progress","content":{"application/json":{"schema":{"$ref":"#/components/schemas/CommandInProgressResponse"}}}})
                }
                ("201", _, _) => {
                    json!({"description":"Resource created","content":{"application/json":{"schema":success_schema.clone()}}})
                }
                ("202", _, _) => {
                    json!({"description":"Durable operation accepted","content":{"application/json":{"schema":success_schema.clone()}}})
                }
                _ => {
                    json!({"description":"Successful response","content":{"application/json":{"schema":success_schema.clone()}}})
                }
            };
            responses
                .as_object_mut()
                .expect("responses")
                .insert((*status).into(), response);
        }
        let mut operation = json!({
            "operationId":operation_id(method,path),
            "tags":[tag],
            "parameters":parameters,
            "responses":responses,
            "security":security
        });
        if let Some(schema) = request_schema {
            operation.as_object_mut().unwrap().insert(
                "requestBody".into(),
                json!({"required":true,"content":{"application/json":{"schema":{"$ref":format!("#/components/schemas/{schema}")}}}}),
            );
        }
        if versioned_mutations.contains(&path) {
            for status in success_statuses(path, method) {
                if *status == "204" {
                    continue;
                }
                operation["responses"][*status]["headers"] = json!({
                    "ETag": {
                        "description":"Strong resource version returned after the command.",
                        "schema":{"type":"string"}
                    }
                });
            }
        }
        item.insert(method.into(), operation);
    }
    let error_schema = json!({"type":"object","required":["error"],"properties":{"error":{"type":"string"},"message":{"type":"string"}},"additionalProperties":false});
    schemas.insert("Error".into(), error_schema);
    let response = |description: &str| json!({"description":description,"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Error"}}}});
    json!({"openapi":"3.1.0","info":{"title":"MakersBrain control API","version":env!("CARGO_PKG_VERSION")},"servers":[{"url":"/"}],"paths":paths,"components":{"schemas":schemas,"responses":{"ValidationError":response("Validation failed"),"AuthenticationError":response("Authentication required"),"AuthorityError":response("Authority refused"),"ConflictError":response("Command conflict or illegal state"),"GoneError":response("The one-time resource is expired, consumed, or unavailable"),"StaleWriteError":response("If-Match is stale"),"PreconditionError":response("A required command header is absent"),"PrivacyGateError":response("Personal-data processing is blocked pending formal approvals")},"securitySchemes":{"rauthy":{"type":"http","scheme":"bearer","bearerFormat":"JWT","description":"Rauthy member access token; workshop authority is resolved from PostgreSQL."},"rauthyOperator":{"type":"http","scheme":"bearer","bearerFormat":"JWT","description":"Rauthy operator-client token plus a current platform role. Sensitive operations require recent strong authentication."}}}})
}

/// Generates the TypeScript client contract from an OpenAPI document.
///
/// The input is deliberately a value rather than route or handler state: the
/// executable composition root remains responsible for assembling its public
/// schemas, while this package owns the stable client projection.
#[must_use]
pub fn typescript_client(contract: &Value) -> String {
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
  authenticationProof?: string;\n\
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
  const response = await fetch(url, {{method: operation.method, signal: options.signal, headers: {{authorization: `Bearer ${{bearerToken}}`, 'content-type': 'application/json', ...(options.authenticationProof ? {{'x-control-authentication-proof': options.authenticationProof}} : {{}}), ...(options.idempotencyKey ? {{'idempotency-key': options.idempotencyKey}} : {{}}), ...(options.ifMatch ? {{'if-match': options.ifMatch}} : {{}})}}, ...(options.body === undefined ? {{}} : {{body: JSON.stringify(options.body)}})}});\n\
  if (response.status === 204) return undefined as T;\n\
  const value: unknown = await response.json().catch(() => ({{error: 'invalid_response'}}));\n\
  if (!response.ok) {{ const error = value as ControlApiError; throw new Error(error.message ?? error.error ?? `Request failed (${{response.status}})`); }}\n\
  return value as T;\n\
}}\n"
    )
}

#[cfg(test)]
mod tests {
    use crate::authentication::PlatformPermission;
    use crate::router::{RouteAccess, version_route_spec};

    use super::*;

    #[test]
    fn package_owns_route_security_status_and_header_transformation() {
        let adoption = PublicRouteSpec {
            path: "/v1/platform/releases/{id}/adopt",
            method: "post",
            handler: "platform_release_adopt",
            access: RouteAccess::Platform(PlatformPermission::OperateFleet),
        };
        let mut schemas = Map::new();
        schemas.insert("RegisteredAtRoot".into(), json!({"type": "string"}));

        let contract = document([version_route_spec(), adoption], schemas);
        let version = &contract["paths"]["/v1/version"]["get"];
        assert_eq!(version["operationId"], "getV1Version");
        assert_eq!(version["security"], json!([]));
        assert!(version["responses"].get("200").is_some());

        let adoption = &contract["paths"]["/v1/platform/releases/{id}/adopt"]["post"];
        assert_eq!(adoption["operationId"], "postV1PlatformReleasesIdAdopt");
        assert_eq!(adoption["security"], json!([{"rauthyOperator": []}]));
        assert!(adoption["responses"].get("202").is_some());
        assert_eq!(
            adoption["responses"]["202"]["headers"]["ETag"]["schema"]["type"],
            "string"
        );
        let header_names = adoption["parameters"]
            .as_array()
            .expect("adoption parameters")
            .iter()
            .filter_map(|parameter| parameter["name"].as_str())
            .collect::<Vec<_>>();
        assert!(header_names.contains(&"Idempotency-Key"));
        assert!(header_names.contains(&"If-Match"));
        assert_eq!(
            contract["components"]["schemas"]["RegisteredAtRoot"],
            json!({"type": "string"})
        );
        assert_eq!(
            contract["components"]["schemas"]["Error"]["additionalProperties"],
            false
        );
    }
}
