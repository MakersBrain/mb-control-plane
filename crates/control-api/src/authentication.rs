//! Rauthy bearer verification and control-plane identity resolution.

use std::collections::HashMap;
use std::str::FromStr as _;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::{HeaderMap, HeaderValue, header};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384, Sha512};
use tokio::sync::RwLock;
use url::Url;
use uuid::Uuid;

use tracing_opentelemetry::OpenTelemetrySpanExt as _;

use control_domain::{WorkshopRole, normalize_email};
use control_persistence::api_authentication::AuthenticationStore;

const JWKS_MAX_BYTES: usize = 256 * 1024;
const CLOCK_LEEWAY_SECONDS: u64 = 30;

/// Compares one internal `Authorization: Bearer` credential exactly.
///
/// The comparison is length-independent and scheme-sensitive. Callers keep
/// the expected credential in their least-capability state and pass only its
/// bytes here; this module owns the authentication parsing rule.
#[must_use]
pub fn exact_bearer(headers: &HeaderMap, expected: &[u8]) -> bool {
    let Some(supplied) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
    else {
        return false;
    };
    let supplied = supplied.as_bytes();
    let mut difference = supplied.len() ^ expected.len();
    for index in 0..supplied.len().max(expected.len()) {
        difference |= usize::from(
            supplied.get(index).copied().unwrap_or_default()
                ^ expected.get(index).copied().unwrap_or_default(),
        );
    }
    difference == 0
}

/// Opaque bearer credential retained by an internal route capability.
///
/// The bytes are deliberately not exposed or debug-formatted; callers can
/// only ask whether a request carries the exact expected credential.
#[derive(Clone)]
pub struct BearerCredential(Box<[u8]>);

impl BearerCredential {
    /// Creates a credential from already-resolved secret bytes.
    #[must_use]
    pub fn from_bytes(bytes: Box<[u8]>) -> Self {
        Self(bytes)
    }

    /// Checks the request's authorization header against this credential.
    #[must_use]
    pub fn authorizes(&self, headers: &HeaderMap) -> bool {
        exact_bearer(headers, &self.0)
    }
}

/// Process-scoped credentials for the API's internal route families.
#[derive(Clone)]
pub struct ApiCredentials {
    internal: BearerCredential,
    metrics: BearerCredential,
    mail_events: BearerCredential,
    release_publish: BearerCredential,
}

impl ApiCredentials {
    /// Bundles already-resolved credentials without exposing their bytes.
    #[must_use]
    pub fn new(
        internal: BearerCredential,
        metrics: BearerCredential,
        mail_events: BearerCredential,
        release_publish: BearerCredential,
    ) -> Self {
        Self {
            internal,
            metrics,
            mail_events,
            release_publish,
        }
    }

    /// Authorizes the internal service route family.
    #[must_use]
    pub fn internal_authorizes(&self, headers: &HeaderMap) -> bool {
        self.internal.authorizes(headers)
    }

    /// Authorizes the metrics route family.
    #[must_use]
    pub fn metrics_authorizes(&self, headers: &HeaderMap) -> bool {
        self.metrics.authorizes(headers)
    }

    /// Authorizes the mail-event route family.
    #[must_use]
    pub fn mail_events_authorizes(&self, headers: &HeaderMap) -> bool {
        self.mail_events.authorizes(headers)
    }

    /// Authorizes the release-publication route family.
    #[must_use]
    pub fn release_publish_authorizes(&self, headers: &HeaderMap) -> bool {
        self.release_publish.authorizes(headers)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
/// Enabled control-plane identity established from a verified bearer token.
pub struct Principal {
    /// Stable control-plane user identifier.
    pub user_id: Uuid,
    /// Exact OIDC issuer.
    pub issuer: String,
    /// Exact OIDC subject.
    pub subject: String,
    /// Normalized current local email.
    pub email: String,
    /// Whether recent token evidence satisfies the step-up policy.
    pub recent_strong_authentication: bool,
}

/// Current workshop membership projected for request-route authorization.
///
/// This observation is not durable mutation authority. Package workflows must
/// independently lock and revalidate membership before admitting effects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkshopRouteMembership {
    workshop_id: Uuid,
    role: WorkshopRole,
    authority_epoch: i32,
}

impl WorkshopRouteMembership {
    /// Builds an exact current-membership observation.
    #[must_use]
    pub fn new(workshop_id: Uuid, role: WorkshopRole, authority_epoch: i32) -> Self {
        Self {
            workshop_id,
            role,
            authority_epoch,
        }
    }

    /// Returns the workshop bound to this observation.
    #[must_use]
    pub fn workshop_id(&self) -> Uuid {
        self.workshop_id
    }

    /// Returns the exact current workshop role.
    #[must_use]
    pub fn role(&self) -> WorkshopRole {
        self.role
    }

    /// Returns the current durable authority epoch.
    #[must_use]
    pub fn authority_epoch(&self) -> i32 {
        self.authority_epoch
    }
}

/// Bounded failures from current workshop-membership projection.
#[derive(Debug, thiserror::Error)]
pub enum WorkshopMembershipError {
    /// No active membership exists for this exact principal and workshop.
    #[error("workshop membership was not found")]
    NotFound,
    /// Durable role data violated the application contract.
    #[error("workshop membership contract drift")]
    ContractDrift,
    /// The durable lookup failed.
    #[error(transparent)]
    Persistence(#[from] control_persistence::PersistenceError),
}

/// Resolves one exact active workshop membership for route authorization.
pub async fn workshop_route_membership(
    store: &AuthenticationStore,
    principal_id: Uuid,
    workshop_id: Uuid,
) -> Result<WorkshopRouteMembership, WorkshopMembershipError> {
    let membership = store
        .active_workshop_membership(principal_id, workshop_id)
        .await?
        .ok_or(WorkshopMembershipError::NotFound)?;
    project_workshop_route_membership(workshop_id, membership.role(), membership.authority_epoch())
}

fn project_workshop_route_membership(
    workshop_id: Uuid,
    stored_role: &str,
    authority_epoch: i32,
) -> Result<WorkshopRouteMembership, WorkshopMembershipError> {
    let role =
        WorkshopRole::from_str(stored_role).map_err(|_| WorkshopMembershipError::ContractDrift)?;
    Ok(WorkshopRouteMembership::new(
        workshop_id,
        role,
        authority_epoch,
    ))
}

/// Method-specific platform capability required by route authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlatformPermission {
    /// Read platform-wide operational state.
    ViewPlatform,
    /// Change platform-wide administrative policy.
    AdministerPlatform,
    /// Reconcile workshops and operate fleet releases.
    OperateFleet,
    /// Start privacy-retention execution.
    RunRetention,
    /// Decide privacy requests and legal holds.
    ReviewPrivacy,
    /// Create and contain privacy incidents.
    RespondSecurity,
    /// Assess incident impact and notification duties.
    AssessIncident,
}

impl PlatformPermission {
    /// Returns whether the current durable role set grants this exact method
    /// capability.
    #[must_use]
    pub fn allows(self, roles: &[String]) -> bool {
        let has = |expected: &str| roles.iter().any(|role| role == expected);
        match self {
            Self::ViewPlatform => !roles.is_empty(),
            Self::AdministerPlatform => has("technical_admin"),
            Self::OperateFleet => has("technical_admin") || has("release_operator"),
            Self::RunRetention => has("technical_admin") || has("privacy_reviewer"),
            Self::ReviewPrivacy => has("privacy_reviewer"),
            Self::RespondSecurity => has("security_responder"),
            Self::AssessIncident => has("security_responder") || has("privacy_reviewer"),
        }
    }
}

/// Opaque method-specific platform authority minted from the current durable
/// role set.
///
/// ```compile_fail
/// use crate::authentication::{PlatformAuthority, PlatformPermission, Principal};
/// # let principal: Principal = todo!();
/// let forged = PlatformAuthority {
///     principal,
///     permission: PlatformPermission::ViewPlatform,
/// };
/// # let _ = forged;
/// ```
#[derive(Debug, Clone)]
pub struct PlatformAuthority {
    principal: Principal,
    permission: PlatformPermission,
}

impl PlatformAuthority {
    pub(crate) fn from_current_roles(principal: Principal, permission: PlatformPermission) -> Self {
        Self {
            principal,
            permission,
        }
    }

    /// Returns the authenticated principal bound to this authority.
    #[must_use]
    pub fn principal(&self) -> &Principal {
        &self.principal
    }

    /// Returns the exact method permission authorized by the route.
    #[must_use]
    pub fn permission(&self) -> PlatformPermission {
        self.permission
    }
}

#[derive(Debug, Clone)]
/// Claims established by bearer signature and claim verification.
pub struct VerifiedToken {
    /// Exact verified issuer.
    pub issuer: String,
    /// Exact verified subject.
    pub subject: String,
    /// Normalized verified email.
    pub email: String,
    /// Whether recent token evidence satisfies the step-up policy.
    pub recent_strong_authentication: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Subject established by authorization-code ID-token verification.
pub struct VerifiedIdToken {
    /// Exact verified subject.
    pub subject: String,
}

/// Bounded authentication failure. The error deliberately carries no token,
/// URL, response body, key identifier, or database detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AuthenticationError {
    /// The supplied credential is absent, invalid, expired, or not associated
    /// with an enabled local identity.
    #[error("authentication failed")]
    Unauthenticated,
    /// OIDC discovery or key material could not be obtained or validated.
    #[error("identity verification metadata is unavailable")]
    MetadataUnavailable,
    /// The bounded OIDC HTTP client could not be constructed.
    #[error("identity verification client is invalid")]
    InvalidClient,
    /// The durable identity lookup failed.
    #[error("identity persistence is unavailable")]
    Persistence,
}

#[derive(Debug, Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    #[allow(dead_code)]
    exp: i64,
    #[serde(rename = "typ")]
    token_type: String,
    azp: Option<String>,
    email: Option<String>,
    #[serde(default)]
    email_verified: bool,
    #[serde(default)]
    amr: Vec<String>,
    auth_time: Option<i64>,
}

/// Rauthy 0.37.2 emits authentication evidence on ID tokens, not access tokens.
/// https://github.com/sebadob/rauthy/blob/v0.37.2/src/jwt/src/claims.rs
#[derive(Debug, Deserialize)]
struct AuthenticationProofClaims {
    sub: String,
    aud: IdTokenAudience,
    typ: String,
    azp: Option<String>,
    at_hash: String,
    amr: Vec<String>,
    auth_time: i64,
}

#[derive(Debug, Deserialize)]
struct IdTokenClaims {
    sub: String,
    aud: IdTokenAudience,
    #[allow(dead_code)]
    exp: i64,
    nonce: String,
    at_hash: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum IdTokenAudience {
    One(String),
    Many(Vec<String>),
}

struct VerificationKey {
    decoding: DecodingKey,
    algorithm: Algorithm,
}

#[derive(Default)]
struct KeyCache {
    keys: HashMap<String, Arc<VerificationKey>>,
    fetched_at: Option<Instant>,
    last_attempt: Option<Instant>,
    jwks_url: Option<Url>,
}

/// Bounded OIDC verifier with a process-local signing-key cache.
pub struct Authenticator {
    issuer: String,
    audience: String,
    discovery_url: Url,
    http: reqwest::Client,
    cache: RwLock<KeyCache>,
    require_mfa: bool,
}

impl Authenticator {
    /// Builds a bounded, redirect-rejecting OIDC verification client.
    pub fn new(
        issuer: Url,
        audience: String,
        discovery_url: Url,
    ) -> Result<Self, AuthenticationError> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("mb-control-plane")
            .timeout(Duration::from_secs(5))
            .connect_timeout(Duration::from_secs(3))
            .build()
            .map_err(|_| AuthenticationError::InvalidClient)?;
        Ok(Self {
            issuer: issuer.to_string(),
            audience,
            discovery_url,
            http,
            cache: RwLock::new(KeyCache::default()),
            require_mfa: true,
        })
    }

    /// Sets whether sensitive actions need a second factor. Without it, a
    /// sign-in with only a password counts too, as long as it is recent.
    #[must_use]
    pub fn require_mfa(mut self, required: bool) -> Self {
        self.require_mfa = required;
        self
    }

    /// Warms and validates the OIDC discovery and signing-key cache.
    pub async fn warm(&self) -> Result<(), AuthenticationError> {
        self.refresh().await
    }

    /// Returns whether at least one validated signing key is cached.
    pub async fn ready(&self) -> bool {
        !self.cache.read().await.keys.is_empty()
    }

    /// Verifies the exact bearer credential in `Authorization`.
    pub async fn verify_headers(
        &self,
        headers: &HeaderMap,
    ) -> Result<VerifiedToken, AuthenticationError> {
        let value = headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
            .filter(|value| !value.is_empty())
            .ok_or(AuthenticationError::Unauthenticated)?;
        let mut verified = self.verify(value).await?;
        let mut proofs = headers.get_all("x-control-authentication-proof").iter();
        if let Some(proof) = proofs.next() {
            if proofs.next().is_some() {
                return Err(AuthenticationError::Unauthenticated);
            }
            let proof = proof
                .to_str()
                .map_err(|_| AuthenticationError::Unauthenticated)?;
            verified.recent_strong_authentication = self
                .verify_authentication_proof(proof, value, &verified.subject)
                .await?;
        }
        Ok(verified)
    }

    /// Resolves a verified token to one enabled durable identity.
    pub async fn authenticate(
        &self,
        headers: &HeaderMap,
        store: &AuthenticationStore,
    ) -> Result<Principal, AuthenticationError> {
        let token = self.verify_headers(headers).await?;
        let Some(identity) = store
            .enabled_identity(&token.issuer, &token.subject)
            .await
            .map_err(|_| AuthenticationError::Persistence)?
        else {
            return Err(AuthenticationError::Unauthenticated);
        };
        Ok(Principal {
            user_id: identity.user_id,
            issuer: token.issuer,
            subject: token.subject,
            email: identity.email,
            recent_strong_authentication: token.recent_strong_authentication,
        })
    }

    /// Validate an authorization-code-flow ID token for one exact Odoo client.
    ///
    /// The audience is supplied by the trusted caller from the workshop path,
    /// never copied from the request body. OIDC permits `at_hash` to be absent
    /// for an ID token returned by the token endpoint; when Rauthy includes it,
    /// it remains a mandatory token-substitution check.
    pub async fn verify_id_token(
        &self,
        token: &str,
        access_token: &str,
        expected_nonce: &str,
        expected_audience: &str,
    ) -> Result<VerifiedIdToken, AuthenticationError> {
        let header = decode_header(token).map_err(|_| AuthenticationError::Unauthenticated)?;
        if header.alg != Algorithm::RS256 {
            return Err(AuthenticationError::Unauthenticated);
        }
        let kid = header.kid.ok_or(AuthenticationError::Unauthenticated)?;
        let key = self.key_for(&kid).await.map_err(|_| {
            tracing::warn!(
                error_class = "verification_key_unavailable",
                "unable to select ID-token verification key"
            );
            AuthenticationError::Unauthenticated
        })?;
        if key.algorithm != Algorithm::RS256 {
            return Err(AuthenticationError::Unauthenticated);
        }
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[&self.issuer]);
        validation.set_audience(&[expected_audience]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub", "nonce"]);
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.leeway = CLOCK_LEEWAY_SECONDS;
        let claims = decode::<IdTokenClaims>(token, &key.decoding, &validation)
            .map_err(|_| AuthenticationError::Unauthenticated)?
            .claims;
        let exact_audience = match &claims.aud {
            IdTokenAudience::One(value) => value == expected_audience,
            IdTokenAudience::Many(values) => {
                let _ = values;
                false
            }
        };
        if !exact_audience
            || claims.sub.trim().is_empty()
            || claims.sub.len() > 512
            || claims.sub.chars().any(char::is_control)
            || !constant_time_equal(claims.nonce.as_bytes(), expected_nonce.as_bytes())
        {
            return Err(AuthenticationError::Unauthenticated);
        }
        if let Some(at_hash) = claims.at_hash {
            let expected = oidc_at_hash(access_token);
            if !constant_time_equal(at_hash.as_bytes(), expected.as_bytes()) {
                return Err(AuthenticationError::Unauthenticated);
            }
        }
        Ok(VerifiedIdToken {
            subject: claims.sub,
        })
    }

    /// Verify supplementary authentication evidence, never an authorization bearer.
    async fn verify_authentication_proof(
        &self,
        proof: &str,
        access_token: &str,
        subject: &str,
    ) -> Result<bool, AuthenticationError> {
        if proof.is_empty() || proof.len() > 32 * 1024 {
            return Err(AuthenticationError::Unauthenticated);
        }
        let header = decode_header(proof).map_err(|_| AuthenticationError::Unauthenticated)?;
        let kid = header.kid.ok_or(AuthenticationError::Unauthenticated)?;
        let key = self.key_for(&kid).await?;
        if header.alg != key.algorithm {
            return Err(AuthenticationError::Unauthenticated);
        }
        let mut validation = Validation::new(key.algorithm);
        validation.set_issuer(&[&self.issuer]);
        validation.set_audience(&[&self.audience]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub", "nbf"]);
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.leeway = CLOCK_LEEWAY_SECONDS;
        let claims = decode::<AuthenticationProofClaims>(proof, &key.decoding, &validation)
            .map_err(|_| AuthenticationError::Unauthenticated)?
            .claims;
        let exact_audience =
            matches!(&claims.aud, IdTokenAudience::One(aud) if aud == &self.audience);
        if !exact_audience
            || claims.typ != "Id"
            || claims.sub != subject
            || claims.azp.as_ref().is_some_and(|azp| azp != &self.audience)
        {
            return Err(AuthenticationError::Unauthenticated);
        }
        // Access-token signature was already verified above. Pinned Rauthy derives
        // at_hash from its access-token algorithm, including SHA-512 for EdDSA:
        // https://github.com/sebadob/rauthy/blob/v0.37.2/src/service/src/token_set.rs
        let access_header =
            decode_header(access_token).map_err(|_| AuthenticationError::Unauthenticated)?;
        let hash = match access_header.alg {
            Algorithm::RS256 => Sha256::digest(access_token.as_bytes()).to_vec(),
            Algorithm::RS384 => Sha384::digest(access_token.as_bytes()).to_vec(),
            Algorithm::RS512 | Algorithm::EdDSA => Sha512::digest(access_token.as_bytes()).to_vec(),
            _ => return Err(AuthenticationError::Unauthenticated),
        };
        let expected = URL_SAFE_NO_PAD.encode(&hash[..hash.len() / 2]);
        if !constant_time_equal(claims.at_hash.as_bytes(), expected.as_bytes()) {
            return Err(AuthenticationError::Unauthenticated);
        }
        Ok(recent_strong_authentication(
            &claims.amr,
            Some(claims.auth_time),
            time::OffsetDateTime::now_utc().unix_timestamp(),
            self.require_mfa,
        ))
    }

    async fn verify(&self, token: &str) -> Result<VerifiedToken, AuthenticationError> {
        let header = decode_header(token).map_err(|_| AuthenticationError::Unauthenticated)?;
        let kid = header.kid.ok_or(AuthenticationError::Unauthenticated)?;
        let key = self.key_for(&kid).await.map_err(|_| {
            tracing::warn!(
                error_class = "verification_key_unavailable",
                "unable to select token verification key"
            );
            AuthenticationError::Unauthenticated
        })?;
        let mut validation = Validation::new(key.algorithm);
        validation.set_issuer(&[&self.issuer]);
        validation.set_audience(&[&self.audience]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.leeway = CLOCK_LEEWAY_SECONDS;
        let claims = decode::<Claims>(token, &key.decoding, &validation)
            .map_err(|_| AuthenticationError::Unauthenticated)?
            .claims;
        if claims.token_type != "Bearer"
            || !claims.email_verified
            || claims.azp.as_ref().is_some_and(|azp| azp != &self.audience)
        {
            return Err(AuthenticationError::Unauthenticated);
        }
        let email = normalize_email(
            claims
                .email
                .as_deref()
                .ok_or(AuthenticationError::Unauthenticated)?,
        )
        .map_err(|_| AuthenticationError::Unauthenticated)?;
        let recent_strong_authentication = recent_strong_authentication(
            &claims.amr,
            claims.auth_time,
            time::OffsetDateTime::now_utc().unix_timestamp(),
            self.require_mfa,
        );
        Ok(VerifiedToken {
            issuer: claims.iss,
            subject: claims.sub,
            email,
            recent_strong_authentication,
        })
    }

    async fn key_for(&self, kid: &str) -> Result<Arc<VerificationKey>, AuthenticationError> {
        {
            let cache = self.cache.read().await;
            if cache
                .fetched_at
                .is_some_and(|at| at.elapsed() < Duration::from_secs(900))
                && let Some(key) = cache.keys.get(kid)
            {
                return Ok(key.clone());
            }
        }
        self.refresh().await?;
        self.cache
            .read()
            .await
            .keys
            .get(kid)
            .cloned()
            .ok_or(AuthenticationError::MetadataUnavailable)
    }

    async fn refresh(&self) -> Result<(), AuthenticationError> {
        {
            let cache = self.cache.read().await;
            if cache.fetched_at.is_some()
                && cache
                    .last_attempt
                    .is_some_and(|at| at.elapsed() < Duration::from_secs(30))
            {
                return Err(AuthenticationError::MetadataUnavailable);
            }
        }
        let jwks_url = match self.cache.read().await.jwks_url.clone() {
            Some(url) => url,
            None => {
                let document: serde_json::Value = self.fetch_json(&self.discovery_url).await?;
                if document.get("issuer").and_then(|v| v.as_str()) != Some(&self.issuer) {
                    return Err(AuthenticationError::MetadataUnavailable);
                }
                let advertised = Url::parse(
                    document
                        .get("jwks_uri")
                        .and_then(|v| v.as_str())
                        .ok_or(AuthenticationError::MetadataUnavailable)?,
                )
                .map_err(|_| AuthenticationError::MetadataUnavailable)?;
                let mut internal = self.discovery_url.clone();
                internal.set_path(advertised.path());
                internal.set_query(advertised.query());
                internal
            }
        };
        let set: jsonwebtoken::jwk::JwkSet = self.fetch_json(&jwks_url).await?;
        let mut keys = HashMap::new();
        for jwk in &set.keys {
            let Some(kid) = jwk.common.key_id.clone() else {
                continue;
            };
            let Some(algorithm) = jwk
                .common
                .key_algorithm
                .and_then(|value| Algorithm::try_from(value).ok())
            else {
                continue;
            };
            if !matches!(
                algorithm,
                Algorithm::RS256
                    | Algorithm::RS384
                    | Algorithm::RS512
                    | Algorithm::ES256
                    | Algorithm::ES384
                    | Algorithm::EdDSA
            ) {
                continue;
            }
            if let Ok(decoding) = DecodingKey::from_jwk(jwk) {
                keys.insert(
                    kid,
                    Arc::new(VerificationKey {
                        decoding,
                        algorithm,
                    }),
                );
            }
        }
        if keys.is_empty() {
            return Err(AuthenticationError::MetadataUnavailable);
        }
        let mut cache = self.cache.write().await;
        cache.keys = keys;
        cache.fetched_at = Some(Instant::now());
        cache.last_attempt = Some(Instant::now());
        cache.jwks_url = Some(jwks_url);
        Ok(())
    }

    async fn fetch_json<T: serde::de::DeserializeOwned>(
        &self,
        url: &Url,
    ) -> Result<T, AuthenticationError> {
        let response = self
            .http
            .get(url.clone())
            .with_current_trace_context()
            .send()
            .await
            .map_err(|_| AuthenticationError::MetadataUnavailable)?
            .error_for_status()
            .map_err(|_| AuthenticationError::MetadataUnavailable)?;
        if response
            .content_length()
            .is_some_and(|size| size as usize > JWKS_MAX_BYTES)
        {
            return Err(AuthenticationError::MetadataUnavailable);
        }
        let bytes = response
            .bytes()
            .await
            .map_err(|_| AuthenticationError::MetadataUnavailable)?;
        if bytes.len() > JWKS_MAX_BYTES {
            return Err(AuthenticationError::MetadataUnavailable);
        }
        serde_json::from_slice(&bytes).map_err(|_| AuthenticationError::MetadataUnavailable)
    }
}

trait TraceRequestBuilderExt: Sized {
    fn with_current_trace_context(self) -> Self;
}

impl TraceRequestBuilderExt for reqwest::RequestBuilder {
    fn with_current_trace_context(self) -> Self {
        let mut carrier = HashMap::new();
        opentelemetry::global::get_text_map_propagator(|propagator| {
            propagator.inject_context(&tracing::Span::current().context(), &mut carrier);
        });
        let Some(trace_parent) = carrier.remove("traceparent") else {
            return self;
        };
        let Ok(mut trace_parent) = HeaderValue::from_str(&trace_parent) else {
            return self;
        };
        trace_parent.set_sensitive(true);
        let mut request = self.header("traceparent", trace_parent);
        if let Some(trace_state) = carrier.remove("tracestate")
            && let Ok(mut trace_state) = HeaderValue::from_str(&trace_state)
        {
            trace_state.set_sensitive(true);
            request = request.header("tracestate", trace_state);
        }
        request
    }
}

fn oidc_at_hash(access_token: &str) -> String {
    let hash = Sha256::digest(access_token.as_bytes());
    URL_SAFE_NO_PAD.encode(&hash[..hash.len() / 2])
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    let mut difference = left.len() ^ right.len();
    for index in 0..left.len().max(right.len()) {
        difference |= usize::from(
            left.get(index).copied().unwrap_or_default()
                ^ right.get(index).copied().unwrap_or_default(),
        );
    }
    difference == 0
}

fn recent_strong_authentication(
    amr: &[String],
    auth_time: Option<i64>,
    now: i64,
    require_mfa: bool,
) -> bool {
    const MAX_AGE_SECONDS: i64 = 10 * 60;
    let Some(auth_time) = auth_time else {
        return false;
    };
    if auth_time > now.saturating_add(CLOCK_LEEWAY_SECONDS as i64)
        || now.saturating_sub(auth_time) > MAX_AGE_SECONDS
    {
        return false;
    }
    let has = |method: &str| amr.iter().any(|value| value.eq_ignore_ascii_case(method));
    has("mfa")
        || has("webauthn")
        || has("passkey")
        || has("fido2")
        || (has("pwd") && (has("otp") || has("totp") || !require_mfa))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Instant;

    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::rsa::KeySize;
    use aws_lc_rs::signature::{KeyPair as _, RSA_PKCS1_SHA256, RsaKeyPair};
    use axum::http::{HeaderMap, HeaderValue, header};
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use jsonwebtoken::{Algorithm, DecodingKey};
    use serde_json::{Value, json};
    use url::Url;

    use super::{
        ApiCredentials, Authenticator, BearerCredential, VerificationKey, WorkshopMembershipError,
        constant_time_equal, oidc_at_hash, project_workshop_route_membership,
        recent_strong_authentication,
    };
    use control_domain::WorkshopRole;
    use uuid::Uuid;

    #[test]
    fn exact_bearer_is_scheme_sensitive_and_length_exact() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer metrics-only-secret"),
        );
        assert!(super::exact_bearer(&headers, b"metrics-only-secret"));
        assert!(!super::exact_bearer(&headers, b"metrics-only-secret-extra"));
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("bearer metrics-only-secret"),
        );
        assert!(!super::exact_bearer(&headers, b"metrics-only-secret"));
    }

    #[test]
    fn api_credentials_keep_route_families_separate() {
        let credentials = ApiCredentials::new(
            BearerCredential::from_bytes(b"internal".to_vec().into_boxed_slice()),
            BearerCredential::from_bytes(b"metrics".to_vec().into_boxed_slice()),
            BearerCredential::from_bytes(b"mail".to_vec().into_boxed_slice()),
            BearerCredential::from_bytes(b"release".to_vec().into_boxed_slice()),
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer metrics"),
        );
        assert!(credentials.metrics_authorizes(&headers));
        assert!(!credentials.internal_authorizes(&headers));
        assert!(!credentials.mail_events_authorizes(&headers));
        assert!(!credentials.release_publish_authorizes(&headers));
    }

    #[test]
    fn workshop_route_membership_projects_exact_role_epoch_and_rejects_contract_drift() {
        let workshop_id = Uuid::new_v4();
        for (stored, expected) in [
            ("owner", WorkshopRole::Owner),
            ("studio_manager", WorkshopRole::StudioManager),
            ("viewer", WorkshopRole::Viewer),
        ] {
            let membership = project_workshop_route_membership(workshop_id, stored, 17)
                .expect("valid durable workshop role");
            assert_eq!(membership.workshop_id(), workshop_id);
            assert_eq!(membership.role(), expected);
            assert_eq!(membership.authority_epoch(), 17);
        }
        assert!(matches!(
            project_workshop_route_membership(workshop_id, "technical_admin", 17),
            Err(WorkshopMembershipError::ContractDrift)
        ));
    }

    fn signed_rs256_token(key: &RsaKeyPair, kid: &str, claims: Value) -> String {
        let header = URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&json!({"alg":"RS256","kid":kid,"typ":"JWT"})).unwrap());
        let claims = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
        let signing_input = format!("{header}.{claims}");
        let mut signature = vec![0_u8; key.public_modulus_len()];
        key.sign(
            &RSA_PKCS1_SHA256,
            &SystemRandom::new(),
            signing_input.as_bytes(),
            &mut signature,
        )
        .unwrap();
        format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature))
    }

    async fn id_token_authenticator(key: &RsaKeyPair, kid: &str) -> Authenticator {
        let authenticator = Authenticator::new(
            Url::parse("https://identity.example.test/").unwrap(),
            "control-api".into(),
            Url::parse("https://identity.internal/.well-known/openid-configuration").unwrap(),
        )
        .unwrap();
        let mut cache = authenticator.cache.write().await;
        cache.keys.insert(
            kid.into(),
            Arc::new(VerificationKey {
                decoding: DecodingKey::from_rsa_der(key.public_key().as_ref()),
                algorithm: Algorithm::RS256,
            }),
        );
        cache.fetched_at = Some(Instant::now());
        drop(cache);
        authenticator
    }

    #[tokio::test]
    async fn supplementary_id_proof_is_bound_to_verified_bearer_and_recent_mfa() {
        let key = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
        let auth = id_token_authenticator(&key, "current-key").await;
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let access_claims = json!({"iss":"https://identity.example.test/", "aud":"control-api",
            "azp":"control-api", "sub":"operator", "exp":now+300,"nbf":now-1,
            "typ":"Bearer","email":"operator@example.test","email_verified":true});
        let access = signed_rs256_token(&key, "current-key", access_claims.clone());
        let proof_claims = json!({"iss":"https://identity.example.test/", "aud":"control-api",
            "azp":"control-api", "sub":"operator", "exp":now+300,"nbf":now-1,
            "typ":"Id","amr":["mfa"],"auth_time":now,"at_hash":oidc_at_hash(&access)});
        let headers = |proof: Option<String>| {
            let mut headers = HeaderMap::new();
            headers.insert(
                header::AUTHORIZATION,
                format!("Bearer {access}").parse().unwrap(),
            );
            if let Some(proof) = proof {
                headers.insert("x-control-authentication-proof", proof.parse().unwrap());
            }
            headers
        };
        assert!(
            !auth
                .verify_headers(&headers(None))
                .await
                .unwrap()
                .recent_strong_authentication
        );
        let signed_proof = signed_rs256_token(&key, "current-key", proof_claims.clone());
        assert!(
            auth.verify_headers(&headers(Some(signed_proof.clone())))
                .await
                .unwrap()
                .recent_strong_authentication
        );
        for (field, value) in [
            ("auth_time", json!(now - 601)),
            ("auth_time", json!(now + 60)),
            ("amr", json!(["pwd"])),
        ] {
            let mut claims = proof_claims.clone();
            claims[field] = value;
            assert!(
                !auth
                    .verify_headers(&headers(Some(signed_rs256_token(
                        &key,
                        "current-key",
                        claims
                    ))))
                    .await
                    .unwrap()
                    .recent_strong_authentication
            );
        }
        for (field, value) in [
            ("sub", json!("other")),
            ("aud", json!("other-client")),
            ("aud", json!(["control-api", "other"])),
            ("azp", json!("other-client")),
            ("typ", json!("Bearer")),
            ("at_hash", json!("substituted")),
            ("exp", json!(now - 60)),
            ("nbf", json!(now + 60)),
            ("iss", json!("https://other.test/")),
        ] {
            let mut claims = proof_claims.clone();
            claims[field] = value;
            assert!(
                auth.verify_headers(&headers(Some(signed_rs256_token(
                    &key,
                    "current-key",
                    claims
                ))))
                .await
                .is_err(),
                "accepted {field}"
            );
        }
        let mut missing = proof_claims.clone();
        missing.as_object_mut().unwrap().remove("at_hash");
        assert!(
            auth.verify_headers(&headers(Some(signed_rs256_token(
                &key,
                "current-key",
                missing
            ))))
            .await
            .is_err()
        );
        let other_key = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
        assert!(
            auth.verify_headers(&headers(Some(signed_rs256_token(
                &other_key,
                "current-key",
                proof_claims
            ))))
            .await
            .is_err()
        );
        let mut substituted = headers(Some(signed_proof.clone()));
        let mut other_access = access_claims;
        other_access["jti"] = json!("different-access");
        substituted.insert(
            header::AUTHORIZATION,
            format!(
                "Bearer {}",
                signed_rs256_token(&key, "current-key", other_access)
            )
            .parse()
            .unwrap(),
        );
        assert!(auth.verify_headers(&substituted).await.is_err());
        let mut id_bearer = HeaderMap::new();
        id_bearer.insert(
            header::AUTHORIZATION,
            format!("Bearer {signed_proof}").parse().unwrap(),
        );
        assert!(auth.verify_headers(&id_bearer).await.is_err());
        let mut duplicates = headers(Some(signed_proof.clone()));
        duplicates.append(
            "x-control-authentication-proof",
            signed_proof.parse().unwrap(),
        );
        assert!(auth.verify_headers(&duplicates).await.is_err());
    }

    #[test]
    fn step_up_requires_recent_strong_evidence() {
        let methods = |values: &[&str]| {
            values
                .iter()
                .map(|value| (*value).to_owned())
                .collect::<Vec<_>>()
        };
        let check = |values: &[&str], auth_time, now, require_mfa| {
            recent_strong_authentication(&methods(values), auth_time, now, require_mfa)
        };
        for require_mfa in [true, false] {
            assert!(check(&["pwd", "mfa"], Some(1_000), 1_300, require_mfa));
            assert!(check(&["webauthn"], Some(1_000), 1_300, require_mfa));
            assert!(!check(&["pwd", "mfa"], Some(1_000), 1_601, require_mfa));
            assert!(!check(&["pwd", "mfa"], None, 1_300, require_mfa));
            assert!(!check(&[], Some(1_000), 1_300, require_mfa));
        }
        // Without the second factor a password counts, but only a recent one.
        assert!(!check(&["pwd"], Some(1_000), 1_300, true));
        assert!(check(&["pwd"], Some(1_000), 1_300, false));
        assert!(!check(&["pwd"], Some(1_000), 1_601, false));
    }

    #[test]
    fn platform_permissions_preserve_the_exact_role_matrix() {
        use super::PlatformPermission;

        let roles = |values: &[&str]| {
            values
                .iter()
                .map(|value| (*value).to_owned())
                .collect::<Vec<_>>()
        };
        assert!(PlatformPermission::ViewPlatform.allows(&roles(&["auditor"])));
        assert!(PlatformPermission::OperateFleet.allows(&roles(&["release_operator"])));
        assert!(PlatformPermission::RunRetention.allows(&roles(&["privacy_reviewer"])));
        assert!(PlatformPermission::RespondSecurity.allows(&roles(&["security_responder"])));
        assert!(!PlatformPermission::AdministerPlatform.allows(&roles(&["release_operator"])));
        assert!(!PlatformPermission::ReviewPrivacy.allows(&roles(&["technical_admin"])));
    }

    #[test]
    fn authorization_code_at_hash_uses_the_oidc_rs256_rule() {
        // OpenID Connect Core's RS256 example access token and expected hash.
        assert_eq!(oidc_at_hash("SlAV32hkKG"), "rXH7QWVTZnXYCou_6Vdpfg");
        assert!(constant_time_equal(b"nonce", b"nonce"));
        assert!(!constant_time_equal(b"nonce", b"nonce2"));
    }

    #[tokio::test]
    async fn id_token_verification_binds_nonce_audience_and_optional_access_token_hash() {
        let key = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
        let authenticator = id_token_authenticator(&key, "current-key").await;
        let audience = "mb-odoo-00112233445566778899aabbccddeeff";
        let access_token = "single-use-access-token";
        let claims = |nonce: &str, audience: &str, at_hash: Option<&str>| {
            let mut claims = json!({
                "iss":"https://identity.example.test/",
                "aud":audience,
                "sub":"stable-rauthy-subject",
                "exp":time::OffsetDateTime::now_utc().unix_timestamp() + 300,
                "nonce":nonce
            });
            if let Some(at_hash) = at_hash {
                claims["at_hash"] = Value::String(at_hash.into());
            }
            claims
        };

        let without_hash = signed_rs256_token(
            &key,
            "current-key",
            claims("expected-nonce", audience, None),
        );
        assert_eq!(
            authenticator
                .verify_id_token(&without_hash, access_token, "expected-nonce", audience)
                .await
                .unwrap()
                .subject,
            "stable-rauthy-subject"
        );

        let valid_hash = oidc_at_hash(access_token);
        let with_hash = signed_rs256_token(
            &key,
            "current-key",
            claims("expected-nonce", audience, Some(&valid_hash)),
        );
        assert!(
            authenticator
                .verify_id_token(&with_hash, access_token, "expected-nonce", audience)
                .await
                .is_ok()
        );
        assert!(
            authenticator
                .verify_id_token(&with_hash, "substituted", "expected-nonce", audience)
                .await
                .is_err()
        );
        let multiple_audiences = signed_rs256_token(
            &key,
            "current-key",
            json!({
                "iss":"https://identity.example.test/",
                "aud":[audience,"mb-odoo-another-workshop"],
                "sub":"stable-rauthy-subject",
                "exp":time::OffsetDateTime::now_utc().unix_timestamp() + 300,
                "nonce":"expected-nonce"
            }),
        );
        assert!(
            authenticator
                .verify_id_token(
                    &multiple_audiences,
                    access_token,
                    "expected-nonce",
                    audience
                )
                .await
                .is_err()
        );
        assert!(
            authenticator
                .verify_id_token(&with_hash, access_token, "wrong-nonce", audience)
                .await
                .is_err()
        );
        assert!(
            authenticator
                .verify_id_token(
                    &with_hash,
                    access_token,
                    "expected-nonce",
                    "mb-odoo-another-workshop",
                )
                .await
                .is_err()
        );
        let wrong_issuer = signed_rs256_token(
            &key,
            "current-key",
            json!({
                "iss":"https://substitute.example.test/",
                "aud":audience,
                "sub":"stable-rauthy-subject",
                "exp":time::OffsetDateTime::now_utc().unix_timestamp() + 300,
                "nonce":"expected-nonce"
            }),
        );
        assert!(
            authenticator
                .verify_id_token(&wrong_issuer, access_token, "expected-nonce", audience)
                .await
                .is_err()
        );
        let expired = signed_rs256_token(
            &key,
            "current-key",
            json!({
                "iss":"https://identity.example.test/",
                "aud":audience,
                "sub":"stable-rauthy-subject",
                "exp":time::OffsetDateTime::now_utc().unix_timestamp() - 300,
                "nonce":"expected-nonce"
            }),
        );
        assert!(
            authenticator
                .verify_id_token(&expired, access_token, "expected-nonce", audience)
                .await
                .is_err()
        );
        assert!(
            authenticator
                .verify_id_token("not-a-jwt", access_token, "expected-nonce", audience)
                .await
                .is_err()
        );
    }
}
