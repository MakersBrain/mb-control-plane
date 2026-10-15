//! Typed, immutable workshop route projections.
//!
//! Parsing is deliberately stricter than rendering. A projection is accepted
//! only when its six-field JSON shape, canonical digest, database identity,
//! hostnames, Paperless mode, and sorted custom-hostname set all agree. This
//! keeps route producers from deriving physical configuration from mutable
//! route-file bytes.

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use uuid::Uuid;

/// Stable, privacy-safe route projection validation failure.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
#[error("{0}")]
pub struct RouteProjectionError(String);

impl RouteProjectionError {
    fn internal(error: impl std::fmt::Display) -> Self {
        Self(error.to_string())
    }
}

type DriverError = RouteProjectionError;

#[derive(Clone, Debug, PartialEq, Eq)]
struct CustomHostnameRoute {
    hostname: String,
    canonical: bool,
}

const PROJECTION_FIELD_COUNT: usize = 6;
const MAX_CUSTOM_HOSTNAMES: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Whether a durable projection renders a route or an absent tombstone.
pub enum RouteDisposition {
    /// The projection must render a route.
    Present,
    /// The projection must render no route bytes.
    Absent,
}

impl RouteDisposition {
    /// Returns the canonical persistence representation.
    #[allow(dead_code)] // consumed by the immutable release-overlay sealer
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Present => "present",
            Self::Absent => "absent",
        }
    }

    /// Parses the exact canonical persistence representation.
    pub fn parse(value: &str) -> Result<Self, RouteProjectionError> {
        match value {
            "present" => Ok(Self::Present),
            "absent" => Ok(Self::Absent),
            _ => Err(DriverError::internal(
                "route projection disposition is invalid",
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Paperless routing behavior bound into a projection.
pub enum PaperlessRouteMode {
    /// No Paperless route is present.
    Absent,
    /// The Paperless route accepts reads and writes.
    ReadWrite,
    /// The Paperless route rejects mutating methods.
    ReadOnly,
}

impl PaperlessRouteMode {
    /// Parses the exact canonical persistence representation.
    pub fn parse(value: &str) -> Result<Self, RouteProjectionError> {
        match value {
            "absent" => Ok(Self::Absent),
            "read_write" => Ok(Self::ReadWrite),
            "read_only" => Ok(Self::ReadOnly),
            _ => Err(DriverError::internal(
                "route projection Paperless mode is invalid",
            )),
        }
    }
}

/// Validated immutable route materialization input.
///
/// Its evidence-bearing fields are intentionally opaque; callers must use
/// [`RouteProjection::parse`] and cannot forge a projection after validation.
///
/// ```compile_fail
/// use control_driver::route_projection::RouteProjection;
/// fn extract_private_evidence(value: RouteProjection) {
///     let RouteProjection { projection_digest, .. } = value;
///     drop(projection_digest);
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteProjection {
    disposition: RouteDisposition,
    database_id: Option<Uuid>,
    database_ref: Option<String>,
    public_hostname: Option<String>,
    paperless_mode: PaperlessRouteMode,
    paperless_hostname: Option<String>,
    custom_hostnames: Vec<CustomHostnameRoute>,
    projection_digest: String,
}

/// Closed runtime names applied to one already-validated projection.
pub struct RouteRuntime<'a> {
    /// Odoo runtime container name.
    pub odoo_upstream: &'a str,
    /// Paperless runtime container name when the projection requires one.
    pub paperless_upstream: Option<&'a str>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
/// Deterministic rendered bytes and their digest.
pub struct RenderedRoute {
    contents: Option<String>,
    rendered_digest: String,
    projection_digest: String,
    disposition: RouteDisposition,
}

impl RenderedRoute {
    /// Returns rendered route bytes, or `None` for an absent projection.
    pub fn contents(&self) -> Option<&str> {
        self.contents.as_deref()
    }

    /// Consumes the evidence and returns its optional rendered route bytes.
    pub fn into_contents(self) -> Option<String> {
        self.contents
    }

    /// Returns the canonical SHA-256 digest of the rendered bytes.
    pub fn rendered_digest(&self) -> &str {
        &self.rendered_digest
    }

    /// Fold one route into a deterministic, streaming set digest. Every
    /// variable-width field is length framed, so callers never concatenate or
    /// retain the rendered fleet. The projection digest and disposition are
    /// bound during rendering and cannot be supplied or relabeled here.
    ///
    /// ```compile_fail
    /// use control_driver::route_projection::{RenderedRoute, RouteDisposition};
    /// use sha2::Sha256;
    /// use uuid::Uuid;
    /// fn relabel(rendered: &RenderedRoute) {
    ///     let _ = rendered.update_evidence_digest(
    ///         &mut Sha256::default(),
    ///         Uuid::new_v4(),
    ///         1,
    ///         "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ///         RouteDisposition::Absent,
    ///     );
    /// }
    /// ```
    #[allow(dead_code)] // consumed by the immutable release-overlay sealer
    pub fn update_evidence_digest(
        &self,
        hasher: &mut Sha256,
        workshop_id: Uuid,
        generation: i64,
    ) -> Result<(), RouteProjectionError> {
        if workshop_id.is_nil() || generation <= 0 {
            return Err(DriverError::internal("route evidence identity is invalid"));
        }
        hasher.update(workshop_id.as_bytes());
        hasher.update(generation.to_be_bytes());
        update_framed(hasher, self.projection_digest.as_bytes())?;
        update_framed(hasher, self.disposition.as_str().as_bytes())?;
        update_framed(hasher, self.rendered_digest.as_bytes())
    }
}

impl RouteProjection {
    /// Parse an optional database projection without weakening absent-route
    /// evidence. Recovery exits historically omit the JSON body for an absent
    /// tombstone, so reconstruct its one canonical six-field value and still
    /// require the persisted digest to match it exactly.
    pub fn parse_optional(
        projection: Option<&Value>,
        expected_digest: &str,
        disposition: RouteDisposition,
    ) -> Result<Self, RouteProjectionError> {
        match (projection, disposition) {
            (Some(projection), disposition) => {
                Self::parse(projection, expected_digest, disposition)
            }
            (None, RouteDisposition::Absent) => {
                let absent = canonical_absent_projection();
                Self::parse(&absent, expected_digest, RouteDisposition::Absent)
            }
            (None, RouteDisposition::Present) => Err(DriverError::internal(
                "present route projection payload is absent",
            )),
        }
    }

    /// Parses a present or absent six-field projection and binds its digest.
    pub fn parse(
        projection: &Value,
        expected_digest: &str,
        disposition: RouteDisposition,
    ) -> Result<Self, RouteProjectionError> {
        if !valid_sha256(expected_digest)
            || projection.as_object().map(serde_json::Map::len) != Some(PROJECTION_FIELD_COUNT)
        {
            return Err(DriverError::internal("route projection shape is invalid"));
        }
        let canonical = serde_jcs::to_vec(projection)
            .map_err(|_| DriverError::internal("route projection is not canonical"))?;
        if format!("sha256:{:x}", Sha256::digest(canonical)) != expected_digest {
            return Err(DriverError::internal(
                "route projection digest does not match its payload",
            ));
        }
        let object = projection
            .as_object()
            .expect("the projection object shape was checked");
        for key in [
            "database_id",
            "database_ref",
            "public_hostname",
            "paperless_mode",
            "paperless_hostname",
            "custom_hostnames",
        ] {
            if !object.contains_key(key) {
                return Err(DriverError::internal("route projection shape is invalid"));
            }
        }

        match disposition {
            RouteDisposition::Absent => {
                let absent = canonical_absent_projection();
                if projection != &absent {
                    return Err(DriverError::internal(
                        "absent route projection shape is invalid",
                    ));
                }
                Ok(Self {
                    disposition,
                    database_id: None,
                    database_ref: None,
                    public_hostname: None,
                    paperless_mode: PaperlessRouteMode::Absent,
                    paperless_hostname: None,
                    custom_hostnames: Vec::new(),
                    projection_digest: expected_digest.to_owned(),
                })
            }
            RouteDisposition::Present => {
                let database_id_text = required_string(projection, "database_id")?;
                let database_id = Uuid::parse_str(database_id_text)
                    .ok()
                    .filter(|value| {
                        value.to_string() == database_id_text
                            && value.get_variant() == uuid::Variant::RFC4122
                            && (1..=5).contains(&value.get_version_num())
                    })
                    .ok_or_else(|| DriverError::internal("route database UUID is invalid"))?;
                let database_ref = required_string(projection, "database_ref")?;
                if database_ref != control_domain::opaque_database_ref(database_id) {
                    return Err(DriverError::internal(
                        "route database reference does not match its UUID",
                    ));
                }
                let public_hostname = projection_hostname(projection, "public_hostname")?;
                let paperless_mode =
                    PaperlessRouteMode::parse(required_string(projection, "paperless_mode")?)?;
                let paperless_hostname = match paperless_mode {
                    PaperlessRouteMode::Absent
                        if projection
                            .get("paperless_hostname")
                            .is_some_and(Value::is_null) =>
                    {
                        None
                    }
                    PaperlessRouteMode::ReadOnly | PaperlessRouteMode::ReadWrite => {
                        Some(projection_hostname(projection, "paperless_hostname")?.to_owned())
                    }
                    PaperlessRouteMode::Absent => {
                        return Err(DriverError::internal(
                            "absent Paperless route has a hostname",
                        ));
                    }
                };
                let custom_hostnames = parse_custom_hostnames(projection)?;
                Ok(Self {
                    disposition,
                    database_id: Some(database_id),
                    database_ref: Some(database_ref.to_owned()),
                    public_hostname: Some(public_hostname.to_owned()),
                    paperless_mode,
                    paperless_hostname,
                    custom_hostnames,
                    projection_digest: expected_digest.to_owned(),
                })
            }
        }
    }

    /// Returns whether this projection is present or absent.
    pub const fn disposition(&self) -> RouteDisposition {
        self.disposition
    }

    /// Returns the validated database identity for a present projection.
    pub const fn database_id(&self) -> Option<Uuid> {
        self.database_id
    }

    /// Returns the opaque database reference for a present projection.
    pub fn database_ref(&self) -> Option<&str> {
        self.database_ref.as_deref()
    }

    /// Returns the stable public hostname for a present projection.
    pub fn public_hostname(&self) -> Option<&str> {
        self.public_hostname.as_deref()
    }

    /// Returns the projection's Paperless routing mode.
    pub const fn paperless_mode(&self) -> PaperlessRouteMode {
        self.paperless_mode
    }

    /// Returns the validated Paperless hostname when enabled.
    pub fn paperless_hostname(&self) -> Option<&str> {
        self.paperless_hostname.as_deref()
    }

    #[allow(dead_code)] // consumed by the immutable release-overlay snapshot
    /// Returns the canonical digest that authenticated the projection payload.
    pub fn projection_digest(&self) -> &str {
        &self.projection_digest
    }

    /// Renders exact immutable route bytes from the validated projection and runtime names.
    pub fn render(
        &self,
        runtime: Option<RouteRuntime<'_>>,
    ) -> Result<RenderedRoute, RouteProjectionError> {
        let contents: Option<String> = match self.disposition {
            RouteDisposition::Absent => {
                if runtime.is_some() {
                    return Err(DriverError::internal(
                        "absent route projection received a runtime",
                    ));
                }
                None
            }
            RouteDisposition::Present => {
                let runtime = runtime.ok_or_else(|| {
                    DriverError::internal("present route projection runtime is absent")
                })?;
                validate_runtime_name(runtime.odoo_upstream)?;
                if let Some(paperless) = runtime.paperless_upstream {
                    validate_runtime_name(paperless)?;
                }
                match (self.paperless_mode, runtime.paperless_upstream) {
                    (PaperlessRouteMode::Absent, None)
                    | (PaperlessRouteMode::ReadOnly | PaperlessRouteMode::ReadWrite, Some(_)) => {}
                    _ => {
                        return Err(DriverError::internal(
                            "Paperless route runtime does not match its projection",
                        ));
                    }
                }
                Some(route_config_for_upstream(
                    self.database_ref
                        .as_deref()
                        .expect("present projections have a database reference"),
                    self.public_hostname
                        .as_deref()
                        .expect("present projections have a public hostname"),
                    runtime.odoo_upstream,
                    self.paperless_hostname
                        .as_deref()
                        .zip(runtime.paperless_upstream),
                    self.paperless_mode == PaperlessRouteMode::ReadOnly,
                    &self.custom_hostnames,
                ))
            }
        };
        let rendered_digest = format!(
            "sha256:{:x}",
            Sha256::digest(contents.as_deref().unwrap_or_default().as_bytes())
        );
        Ok(RenderedRoute {
            contents,
            rendered_digest,
            projection_digest: self.projection_digest.clone(),
            disposition: self.disposition,
        })
    }

    /// Renders deterministic maintenance responses without runtime upstreams.
    pub fn render_maintenance(&self) -> Result<RenderedRoute, RouteProjectionError> {
        let contents: Option<String> = match self.disposition {
            RouteDisposition::Absent => None,
            RouteDisposition::Present => {
                let mut hostnames = vec![
                    self.public_hostname
                        .as_deref()
                        .expect("present projections have a public hostname"),
                ];
                hostnames.extend(self.paperless_hostname.as_deref());
                hostnames.extend(
                    self.custom_hostnames
                        .iter()
                        .map(|route| route.hostname.as_str()),
                );
                hostnames.sort_unstable();
                hostnames.dedup();
                Some(
                    hostnames
                        .iter()
                        .map(|name| format!("server {{\n  listen 8080;\n  server_name {name};\n  add_header Retry-After 120 always;\n  location / {{ return 503; }}\n}}\n"))
                        .collect(),
                )
            }
        };
        let rendered_digest = format!(
            "sha256:{:x}",
            Sha256::digest(contents.as_deref().unwrap_or_default().as_bytes())
        );
        Ok(RenderedRoute {
            contents,
            rendered_digest,
            projection_digest: self.projection_digest.clone(),
            disposition: self.disposition,
        })
    }
}

fn canonical_absent_projection() -> Value {
    json!({"database_id":null,"database_ref":null,
        "public_hostname":null,"paperless_mode":"absent",
        "paperless_hostname":null,"custom_hostnames":[]})
}

fn required_string<'a>(projection: &'a Value, key: &str) -> Result<&'a str, DriverError> {
    projection
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| DriverError::internal(format!("route projection {key} is invalid")))
}

fn projection_hostname<'a>(projection: &'a Value, key: &str) -> Result<&'a str, DriverError> {
    let value = required_string(projection, key)?;
    if hostname_is_valid(value) {
        Ok(value)
    } else {
        Err(DriverError::internal(format!(
            "route projection {key} is invalid"
        )))
    }
}

fn hostname_is_valid(value: &str) -> bool {
    (3..=253).contains(&value.len())
        && value
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && value
            .bytes()
            .last()
            .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && !value.contains("..")
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'.')
        })
}

fn validate_runtime_name(value: &str) -> Result<(), DriverError> {
    if (1..=128).contains(&value.len())
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
    {
        Ok(())
    } else {
        Err(DriverError::internal("unsafe deterministic runtime name"))
    }
}

fn route_config_for_upstream(
    database_ref: &str,
    odoo_hostname: &str,
    odoo_container: &str,
    paperless: Option<(&str, &str)>,
    paperless_read_only: bool,
    custom_hostnames: &[CustomHostnameRoute],
) -> String {
    let custom_canonical = custom_hostnames
        .iter()
        .find(|route| route.canonical)
        .map(|route| route.hostname.as_str());
    let canonical = custom_canonical.unwrap_or(odoo_hostname);
    let proxy_names = if custom_canonical.is_some() {
        vec![canonical, odoo_hostname]
    } else {
        vec![canonical]
    };
    let mut config = format!(
        "server {{\n  listen 8080;\n  server_name {};\n  location / {{\n    proxy_http_version 1.1;\n    proxy_set_header Host $host;\n    proxy_set_header X-Forwarded-Host $host;\n    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n    proxy_set_header X-Forwarded-Proto $forwarded_proto;\n    proxy_set_header Upgrade $http_upgrade;\n    proxy_set_header Connection $connection_upgrade;\n    proxy_set_header X-Odoo-Dbfilter '^{}\\Z';\n    proxy_set_header X-Odoo-Database '{1}';\n    set $tenant_upstream \"{odoo_container}:8069\";\n    proxy_pass http://$tenant_upstream;\n  }}\n}}\n",
        proxy_names.join(" "),
        database_ref
    );
    let redirects = if custom_canonical.is_some() {
        custom_hostnames
            .iter()
            .filter(|route| !route.canonical)
            .map(|route| route.hostname.as_str())
            .collect::<Vec<_>>()
    } else {
        custom_hostnames
            .iter()
            .map(|route| route.hostname.as_str())
            .collect::<Vec<_>>()
    };
    if !redirects.is_empty() {
        config.push_str(&format!(
            "server {{\n  listen 8080;\n  server_name {};\n  return 308 https://{canonical}$request_uri;\n}}\n",
            redirects.join(" ")
        ));
    }
    if let Some((paperless_hostname, paperless_container)) = paperless {
        let mutation_gate = if paperless_read_only {
            "    limit_except GET HEAD OPTIONS { deny all; }\n"
        } else {
            ""
        };
        config.push_str(&format!(
            "server {{\n  listen 8080;\n  server_name {paperless_hostname};\n  location / {{\n{mutation_gate}    proxy_http_version 1.1;\n    proxy_set_header Host $host;\n    proxy_set_header X-Forwarded-Host $host;\n    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n    proxy_set_header X-Forwarded-Proto $forwarded_proto;\n    proxy_set_header Upgrade $http_upgrade;\n    proxy_set_header Connection $connection_upgrade;\n    set $tenant_upstream \"{paperless_container}:8000\";\n    proxy_pass http://$tenant_upstream;\n  }}\n}}\n"
        ));
    }
    config
}

fn parse_custom_hostnames(projection: &Value) -> Result<Vec<CustomHostnameRoute>, DriverError> {
    let values = projection
        .get("custom_hostnames")
        .and_then(Value::as_array)
        .filter(|values| values.len() <= MAX_CUSTOM_HOSTNAMES)
        .ok_or_else(|| DriverError::internal("custom hostname projection is invalid"))?;
    let mut result = Vec::with_capacity(values.len());
    let mut previous: Option<&str> = None;
    let mut canonical_seen = false;
    for value in values {
        let object = value.as_object().filter(|object| {
            object.len() == 2 && object.contains_key("hostname") && object.contains_key("canonical")
        });
        let object =
            object.ok_or_else(|| DriverError::internal("custom hostname projection is invalid"))?;
        let hostname = projection_hostname(value, "hostname")?;
        if previous.is_some_and(|previous| previous >= hostname) {
            return Err(DriverError::internal(
                "custom hostname projection is not strictly ordered",
            ));
        }
        let canonical = object
            .get("canonical")
            .and_then(Value::as_bool)
            .ok_or_else(|| DriverError::internal("custom hostname canonical flag is invalid"))?;
        if canonical && canonical_seen {
            return Err(DriverError::internal(
                "custom hostname projection has multiple canonical names",
            ));
        }
        canonical_seen |= canonical;
        previous = Some(hostname);
        result.push(CustomHostnameRoute {
            hostname: hostname.to_owned(),
            canonical,
        });
    }
    Ok(result)
}

fn valid_sha256(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

#[allow(dead_code)] // consumed through the future release-overlay evidence API
fn update_framed(hasher: &mut Sha256, value: &[u8]) -> Result<(), DriverError> {
    let length = u32::try_from(value.len())
        .map_err(|_| DriverError::internal("route evidence field exceeded its bound"))?;
    hasher.update(length.to_be_bytes());
    hasher.update(value);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(projection: &Value) -> String {
        format!(
            "sha256:{:x}",
            Sha256::digest(serde_jcs::to_vec(projection).unwrap())
        )
    }

    fn present(mode: &str, paperless: Value, custom: Value) -> Value {
        let id = Uuid::parse_str("018f0b90-2f62-4c87-8a9d-20dc21a55701").unwrap();
        json!({
            "database_id": id,
            "database_ref": control_domain::opaque_database_ref(id),
            "public_hostname": "tenant.example.test",
            "paperless_mode": mode,
            "paperless_hostname": paperless,
            "custom_hostnames": custom,
        })
    }

    fn full_feature_route_golden(read_only: bool) -> String {
        let mutation_gate = if read_only {
            "    limit_except GET HEAD OPTIONS { deny all; }\n"
        } else {
            ""
        };
        format!(
            "server {{\n  listen 8080;\n  server_name shop.example.test tenant.example.test;\n  location / {{\n    proxy_http_version 1.1;\n    proxy_set_header Host $host;\n    proxy_set_header X-Forwarded-Host $host;\n    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n    proxy_set_header X-Forwarded-Proto $forwarded_proto;\n    proxy_set_header Upgrade $http_upgrade;\n    proxy_set_header Connection $connection_upgrade;\n    proxy_set_header X-Odoo-Dbfilter '^mb_018f0b902f624c878a9d20dc21a55701\\Z';\n    proxy_set_header X-Odoo-Database 'mb_018f0b902f624c878a9d20dc21a55701';\n    set $tenant_upstream \"odoo-green:8069\";\n    proxy_pass http://$tenant_upstream;\n  }}\n}}\nserver {{\n  listen 8080;\n  server_name a.example.test;\n  return 308 https://shop.example.test$request_uri;\n}}\nserver {{\n  listen 8080;\n  server_name docs.example.test;\n  location / {{\n{mutation_gate}    proxy_http_version 1.1;\n    proxy_set_header Host $host;\n    proxy_set_header X-Forwarded-Host $host;\n    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n    proxy_set_header X-Forwarded-Proto $forwarded_proto;\n    proxy_set_header Upgrade $http_upgrade;\n    proxy_set_header Connection $connection_upgrade;\n    set $tenant_upstream \"paperless-tenant:8000\";\n    proxy_pass http://$tenant_upstream;\n  }}\n}}\n"
        )
    }

    const MAINTENANCE_GOLDEN: &str = concat!(
        "server {\n  listen 8080;\n  server_name a.example.test;\n  add_header Retry-After 120 always;\n  location / { return 503; }\n}\n",
        "server {\n  listen 8080;\n  server_name docs.example.test;\n  add_header Retry-After 120 always;\n  location / { return 503; }\n}\n",
        "server {\n  listen 8080;\n  server_name shop.example.test;\n  add_header Retry-After 120 always;\n  location / { return 503; }\n}\n",
        "server {\n  listen 8080;\n  server_name tenant.example.test;\n  add_header Retry-After 120 always;\n  location / { return 503; }\n}\n",
    );

    #[test]
    fn renders_canonical_and_paperless_modes() {
        let plain = present("absent", Value::Null, json!([]));
        let parsed =
            RouteProjection::parse(&plain, &digest(&plain), RouteDisposition::Present).unwrap();
        let rendered = parsed
            .render(Some(RouteRuntime {
                odoo_upstream: "odoo-blue",
                paperless_upstream: None,
            }))
            .unwrap();
        assert_eq!(
            rendered.contents().unwrap(),
            format!(
                "server {{\n  listen 8080;\n  server_name tenant.example.test;\n  location / {{\n    proxy_http_version 1.1;\n    proxy_set_header Host $host;\n    proxy_set_header X-Forwarded-Host $host;\n    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n    proxy_set_header X-Forwarded-Proto $forwarded_proto;\n    proxy_set_header Upgrade $http_upgrade;\n    proxy_set_header Connection $connection_upgrade;\n    proxy_set_header X-Odoo-Dbfilter '^{}\\Z';\n    proxy_set_header X-Odoo-Database '{0}';\n    set $tenant_upstream \"odoo-blue:8069\";\n    proxy_pass http://$tenant_upstream;\n  }}\n}}\n",
                parsed.database_ref().unwrap()
            )
        );

        for (mode, read_only) in [("read_write", false), ("read_only", true)] {
            let value = present(
                mode,
                json!("docs.example.test"),
                json!([
                    {"hostname":"a.example.test","canonical":false},
                    {"hostname":"shop.example.test","canonical":true}
                ]),
            );
            let parsed =
                RouteProjection::parse(&value, &digest(&value), RouteDisposition::Present).unwrap();
            let rendered = parsed
                .render(Some(RouteRuntime {
                    odoo_upstream: "odoo-green",
                    paperless_upstream: Some("paperless-tenant"),
                }))
                .unwrap();
            assert_eq!(
                rendered.contents().unwrap(),
                full_feature_route_golden(read_only)
            );
            assert_eq!(
                rendered.rendered_digest(),
                if read_only {
                    "sha256:15b9efdd3f2792fa03129f5e1d7cb62a981c8403d711cee287f9997178bd148a"
                } else {
                    "sha256:73d72889f9748c019c65a1dc559d294f1962bc4f96217d54e46a6155c888354b"
                },
                "{mode} full-feature route digest drifted"
            );
        }
    }

    #[test]
    fn custom_canonical_and_maintenance_render_deterministically() {
        let value = present(
            "read_only",
            json!("docs.example.test"),
            json!([
                {"hostname":"a.example.test","canonical":false},
                {"hostname":"shop.example.test","canonical":true}
            ]),
        );
        let parsed =
            RouteProjection::parse(&value, &digest(&value), RouteDisposition::Present).unwrap();
        let maintenance = parsed.render_maintenance().unwrap();
        assert_eq!(maintenance.contents().unwrap(), MAINTENANCE_GOLDEN);
        assert_eq!(
            maintenance.rendered_digest(),
            "sha256:e48899786f55e60ccfa0d606ace9356be8cf532ff4f27ee90dcce5d29fe04249"
        );
    }

    #[test]
    fn absent_route_has_canonical_empty_render_and_streaming_evidence() {
        let value = canonical_absent_projection();
        let parsed =
            RouteProjection::parse(&value, &digest(&value), RouteDisposition::Absent).unwrap();
        let rendered = parsed.render(None).unwrap();
        assert_eq!(rendered.contents(), None);
        assert_eq!(
            rendered.rendered_digest(),
            format!("sha256:{:x}", Sha256::digest([]))
        );
        let workshop = Uuid::new_v4();
        let mut first = Sha256::new();
        rendered
            .update_evidence_digest(&mut first, workshop, 1)
            .unwrap();
        let mut second = Sha256::new();
        rendered
            .update_evidence_digest(&mut second, workshop, 1)
            .unwrap();
        assert_eq!(first.finalize(), second.finalize());
    }

    #[test]
    fn rendered_evidence_cannot_be_substituted_with_caller_labels() {
        let value = present("absent", Value::Null, json!([]));
        let parsed =
            RouteProjection::parse(&value, &digest(&value), RouteDisposition::Present).unwrap();
        let rendered = parsed
            .render(Some(RouteRuntime {
                odoo_upstream: "odoo-blue",
                paperless_upstream: None,
            }))
            .unwrap();
        let workshop = Uuid::new_v4();
        let mut actual = Sha256::new();
        rendered
            .update_evidence_digest(&mut actual, workshop, 7)
            .unwrap();

        let mut relabeled = Sha256::new();
        relabeled.update(workshop.as_bytes());
        relabeled.update(7_i64.to_be_bytes());
        update_framed(
            &mut relabeled,
            b"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        .unwrap();
        update_framed(&mut relabeled, RouteDisposition::Absent.as_str().as_bytes()).unwrap();
        update_framed(&mut relabeled, rendered.rendered_digest().as_bytes()).unwrap();

        assert_ne!(actual.finalize(), relabeled.finalize());
        assert_eq!(rendered.projection_digest, parsed.projection_digest());
        assert_eq!(rendered.disposition, parsed.disposition());
    }

    #[test]
    fn optional_absent_projection_reconstructs_only_the_canonical_digest() {
        let absent = canonical_absent_projection();
        let expected_digest = digest(&absent);
        let parsed =
            RouteProjection::parse_optional(None, &expected_digest, RouteDisposition::Absent)
                .unwrap();
        assert_eq!(parsed.disposition(), RouteDisposition::Absent);
        assert!(parsed.render(None).unwrap().contents().is_none());
        assert!(
            RouteProjection::parse_optional(
                None,
                &format!("sha256:{}", "0".repeat(64)),
                RouteDisposition::Absent,
            )
            .is_err()
        );
        assert!(
            RouteProjection::parse_optional(None, &expected_digest, RouteDisposition::Present)
                .is_err()
        );
    }

    #[test]
    fn rejects_digest_shape_identity_hostname_and_custom_drift() {
        let base = present("absent", Value::Null, json!([]));
        assert!(
            RouteProjection::parse(
                &base,
                &format!("sha256:{}", "0".repeat(64)),
                RouteDisposition::Present
            )
            .is_err()
        );

        let mut extra = base.clone();
        extra["extra"] = json!(true);
        assert!(
            RouteProjection::parse(&extra, &digest(&extra), RouteDisposition::Present).is_err()
        );

        let mut wrong_ref = base.clone();
        wrong_ref["database_ref"] = json!("mb_00000000000000000000000000000000");
        assert!(
            RouteProjection::parse(&wrong_ref, &digest(&wrong_ref), RouteDisposition::Present)
                .is_err()
        );

        let mut version_seven = base.clone();
        version_seven["database_id"] = json!("018f0b90-2f62-7c87-8a9d-20dc21a55701");
        assert!(
            RouteProjection::parse(
                &version_seven,
                &digest(&version_seven),
                RouteDisposition::Present
            )
            .is_err()
        );

        let mut hostname = base;
        hostname["public_hostname"] = json!("Tenant..example.test");
        assert!(
            RouteProjection::parse(&hostname, &digest(&hostname), RouteDisposition::Present)
                .is_err()
        );

        for custom in [
            json!([{"hostname":"z.example.test","canonical":false},{"hostname":"a.example.test","canonical":false}]),
            json!([{"hostname":"a.example.test","canonical":true},{"hostname":"b.example.test","canonical":true}]),
            json!([{"hostname":"a.example.test","canonical":false,"extra":true}]),
        ] {
            let value = present("absent", Value::Null, custom);
            assert!(
                RouteProjection::parse(&value, &digest(&value), RouteDisposition::Present).is_err()
            );
        }
    }

    #[test]
    fn rejects_paperless_and_runtime_shape_mismatches() {
        let value = present("read_only", Value::Null, json!([]));
        assert!(
            RouteProjection::parse(&value, &digest(&value), RouteDisposition::Present).is_err()
        );
        let value = present("absent", json!("docs.example.test"), json!([]));
        assert!(
            RouteProjection::parse(&value, &digest(&value), RouteDisposition::Present).is_err()
        );

        let value = present("read_write", json!("docs.example.test"), json!([]));
        let parsed =
            RouteProjection::parse(&value, &digest(&value), RouteDisposition::Present).unwrap();
        assert!(
            parsed
                .render(Some(RouteRuntime {
                    odoo_upstream: "odoo",
                    paperless_upstream: None
                }))
                .is_err()
        );
        assert!(
            parsed
                .render(Some(RouteRuntime {
                    odoo_upstream: "../odoo",
                    paperless_upstream: Some("paperless")
                }))
                .is_err()
        );
    }

    #[test]
    fn streaming_evidence_rejects_nil_workshops() {
        let value = present("absent", Value::Null, json!([]));
        let parsed =
            RouteProjection::parse(&value, &digest(&value), RouteDisposition::Present).unwrap();
        let rendered = parsed
            .render(Some(RouteRuntime {
                odoo_upstream: "odoo",
                paperless_upstream: None,
            }))
            .unwrap();
        assert!(
            rendered
                .update_evidence_digest(&mut Sha256::new(), Uuid::nil(), 1)
                .is_err()
        );
    }
}
