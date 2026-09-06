//! Verification and opaque authority for signed workshop invitations.

use std::collections::HashMap;
use std::path::Path;

use base64::Engine;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use thiserror::Error;
use uuid::Uuid;

const ISSUER: &str = "mb-control";
const AUDIENCE: &str = "mb-invitation";
const MEDIA_TYPE: &str = "mb-invitation+jwt";

#[derive(Debug, Deserialize)]
struct WireClaims {
    #[serde(rename = "iss")]
    _issuer: String,
    #[serde(rename = "aud")]
    _audience: String,
    jti: Uuid,
    #[serde(rename = "gen")]
    generation: i32,
    iat: i64,
    nbf: i64,
    exp: i64,
}

/// Claims emitted only after an invitation signature and contract are verified.
///
/// The private fields are the authority boundary. Callers cannot substitute an
/// invitation identifier or generation after verification.
///
/// ```compile_fail
/// use control_api::invitation::VerifiedInvitation;
/// use uuid::Uuid;
/// let _forged = VerifiedInvitation {
///     invitation_id: Uuid::nil(), generation: 1, verifier_brand: Uuid::nil(),
/// };
/// ```
#[derive(Clone, Copy)]
pub struct VerifiedInvitation {
    invitation_id: Uuid,
    generation: i32,
    verifier_brand: Uuid,
}

impl VerifiedInvitation {
    /// Returns the signed invitation identifier.
    #[must_use]
    pub fn invitation_id(self) -> Uuid {
        self.invitation_id
    }

    /// Returns the signed invitation generation.
    #[must_use]
    pub fn generation(self) -> i32 {
        self.generation
    }
}

/// Opaque invitation and bearer-identity tuple accepted by the workflow.
///
/// ```compile_fail
/// use control_api::invitation::VerifiedInvitationAcceptance;
/// let _forged = VerifiedInvitationAcceptance {
///     invitation: panic!("no verified invitation"),
///     issuer: "issuer".into(), subject: "subject".into(), email: "a@example.test".into(),
/// };
/// ```
pub struct VerifiedInvitationAcceptance {
    invitation: VerifiedInvitation,
    issuer: String,
    subject: String,
    email: String,
}

impl VerifiedInvitationAcceptance {
    pub(crate) fn into_parts(self) -> (VerifiedInvitation, String, String, String) {
        (self.invitation, self.issuer, self.subject, self.email)
    }
}

/// Configured verifier for invitation JWTs.
pub struct InvitationVerifier {
    keys: HashMap<String, DecodingKey>,
    brand: Uuid,
}

/// Closed invitation verification failure.
#[derive(Debug, Error)]
pub enum InvitationTokenError {
    /// The verification key set cannot be loaded safely.
    #[error("invitation key configuration is invalid")]
    KeyConfiguration,
    /// The supplied token fails the signed invitation contract.
    #[error("invitation token is invalid")]
    Invalid,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerificationKeySet {
    keys: HashMap<String, String>,
}

impl InvitationVerifier {
    /// Constructs a verifier from one PEM-encoded Ed25519 public key.
    pub fn from_ed_pem(key_id: String, pem: &[u8]) -> Result<Self, InvitationTokenError> {
        if key_id.trim().is_empty() {
            return Err(InvitationTokenError::KeyConfiguration);
        }
        let key =
            DecodingKey::from_ed_pem(pem).map_err(|_| InvitationTokenError::KeyConfiguration)?;
        Ok(Self {
            keys: HashMap::from([(key_id, key)]),
            brand: Uuid::new_v4(),
        })
    }

    /// Loads the exact configured Ed25519 verification-key set.
    pub fn from_json_file(path: &Path) -> Result<Self, InvitationTokenError> {
        let bytes = std::fs::read(path).map_err(|_| InvitationTokenError::KeyConfiguration)?;
        let configured: VerificationKeySet =
            serde_json::from_slice(&bytes).map_err(|_| InvitationTokenError::KeyConfiguration)?;
        if configured.keys.is_empty() {
            return Err(InvitationTokenError::KeyConfiguration);
        }
        let mut keys = HashMap::new();
        for (key_id, encoded) in configured.keys {
            if key_id.trim().is_empty() {
                return Err(InvitationTokenError::KeyConfiguration);
            }
            let der = base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .map_err(|_| InvitationTokenError::KeyConfiguration)?;
            keys.insert(key_id, DecodingKey::from_ed_der(&der));
        }
        Ok(Self {
            keys,
            brand: Uuid::new_v4(),
        })
    }

    /// Verifies a token and returns an opaque, non-substitutable authority.
    pub fn verify(&self, token: &str) -> Result<VerifiedInvitation, InvitationTokenError> {
        if token.len() > 4096 {
            return Err(InvitationTokenError::Invalid);
        }
        let header = decode_header(token).map_err(|_| InvitationTokenError::Invalid)?;
        if header.alg != Algorithm::EdDSA || header.typ.as_deref() != Some(MEDIA_TYPE) {
            return Err(InvitationTokenError::Invalid);
        }
        let key_id = header.kid.ok_or(InvitationTokenError::Invalid)?;
        let key = self
            .keys
            .get(&key_id)
            .ok_or(InvitationTokenError::Invalid)?;
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.set_issuer(&[ISSUER]);
        validation.set_audience(&[AUDIENCE]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "nbf"]);
        validation.leeway = 30;
        let claims = decode::<WireClaims>(token, key, &validation)
            .map_err(|_| InvitationTokenError::Invalid)?
            .claims;
        if claims.generation < 1 || claims.exp <= claims.iat || claims.nbf != claims.iat {
            return Err(InvitationTokenError::Invalid);
        }
        Ok(VerifiedInvitation {
            invitation_id: claims.jti,
            generation: claims.generation,
            verifier_brand: self.brand,
        })
    }

    /// Binds an authenticated bearer identity to authority minted by this verifier.
    pub fn bind_identity(
        &self,
        invitation: VerifiedInvitation,
        issuer: String,
        subject: String,
        email: String,
    ) -> Result<VerifiedInvitationAcceptance, InvitationTokenError> {
        if !self.authorizes(invitation) {
            return Err(InvitationTokenError::Invalid);
        }
        Ok(VerifiedInvitationAcceptance {
            invitation,
            issuer,
            subject,
            email,
        })
    }

    pub(crate) fn authorizes(&self, invitation: VerifiedInvitation) -> bool {
        invitation.verifier_brand == self.brand
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{EncodingKey, Header, encode};
    use serde::Serialize;
    use time::OffsetDateTime;

    #[derive(Serialize)]
    struct TestClaims {
        iss: &'static str,
        aud: &'static str,
        jti: Uuid,
        #[serde(rename = "gen")]
        generation: i32,
        iat: i64,
        nbf: i64,
        exp: i64,
    }

    #[test]
    fn verifier_mints_exact_opaque_claims_from_a_valid_signature() {
        let private = include_bytes!("../../../test-fixtures/invitation-private.pem");
        let public = include_bytes!("../../../test-fixtures/invitation-public.pem");
        let invitation_id = Uuid::new_v4();
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some("test-1".into());
        header.typ = Some(MEDIA_TYPE.into());
        let token = encode(
            &header,
            &TestClaims {
                iss: ISSUER,
                aud: AUDIENCE,
                jti: invitation_id,
                generation: 3,
                iat: now,
                nbf: now,
                exp: now + 3600,
            },
            &EncodingKey::from_ed_pem(private).expect("test invitation private key"),
        )
        .expect("sign invitation");
        let verified = InvitationVerifier::from_ed_pem("test-1".into(), public)
            .expect("load public key")
            .verify(&token)
            .expect("verify invitation");
        assert_eq!(verified.invitation_id(), invitation_id);
        assert_eq!(verified.generation(), 3);
        let separately_configured = InvitationVerifier::from_ed_pem("test-1".into(), public)
            .expect("load same public key into an untrusted verifier instance");
        assert!(!separately_configured.authorizes(verified));
        assert!(
            separately_configured
                .bind_identity(
                    verified,
                    "issuer".into(),
                    "subject".into(),
                    "person@example.test".into(),
                )
                .is_err()
        );
    }
}
