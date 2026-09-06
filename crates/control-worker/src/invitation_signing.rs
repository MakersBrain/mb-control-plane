//! Private-key signing for durable invitation deliveries.

use std::collections::HashMap;
use std::path::Path;

use base64::Engine as _;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use time::OffsetDateTime;
use uuid::Uuid;

const ISSUER: &str = "mb-control";
const AUDIENCE: &str = "mb-invitation";
const MEDIA_TYPE: &str = "mb-invitation+jwt";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct SigningClaims {
    iss: String,
    aud: String,
    jti: Uuid,
    r#gen: i32,
    iat: i64,
    nbf: i64,
    exp: i64,
}

/// Closed invitation-signing failure without key or token detail.
#[derive(Debug, Error, PartialEq, Eq)]
pub(super) enum InvitationSigningError {
    /// The configured key ring or selected key is unavailable or malformed.
    #[error("invitation signing key configuration is invalid")]
    KeyConfiguration,
    /// The requested claims or token encoding violate the invitation contract.
    #[error("invitation signing request is invalid")]
    Invalid,
}

/// Reloadable Ed25519 invitation signer.
///
/// This type deliberately has no `Debug` implementation because it owns
/// private signing keys.
pub(super) struct InvitationSigner {
    keys: HashMap<String, EncodingKey>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SigningKeySet {
    keys: HashMap<String, String>,
}

impl InvitationSigner {
    /// Loads an exact JSON key ring and requires the configured current key.
    ///
    /// # Errors
    ///
    /// Returns [`InvitationSigningError::KeyConfiguration`] when the file,
    /// JSON shape, key identifiers, key bytes, or current-key selection are
    /// invalid.
    pub(super) fn from_json_file(
        current_key_id: String,
        path: &Path,
    ) -> Result<Self, InvitationSigningError> {
        if current_key_id.trim().is_empty() {
            return Err(InvitationSigningError::KeyConfiguration);
        }
        let bytes = std::fs::read(path).map_err(|_| InvitationSigningError::KeyConfiguration)?;
        let configured: SigningKeySet =
            serde_json::from_slice(&bytes).map_err(|_| InvitationSigningError::KeyConfiguration)?;
        let mut keys = HashMap::new();
        for (key_id, encoded) in configured.keys {
            if key_id.trim().is_empty() {
                return Err(InvitationSigningError::KeyConfiguration);
            }
            let der = base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .map_err(|_| InvitationSigningError::KeyConfiguration)?;
            keys.insert(key_id, EncodingKey::from_ed_der(&der));
        }
        if !keys.contains_key(&current_key_id) {
            return Err(InvitationSigningError::KeyConfiguration);
        }
        Ok(Self { keys })
    }

    /// Signs an invitation with its generation-pinned retained key.
    ///
    /// # Errors
    ///
    /// Returns [`InvitationSigningError::KeyConfiguration`] when `key_id` is
    /// absent and [`InvitationSigningError::Invalid`] for invalid claim timing
    /// or an encoding failure.
    pub(super) fn sign_with_key_id(
        &self,
        key_id: &str,
        invitation_id: Uuid,
        generation: i32,
        issued_at: OffsetDateTime,
        expires_at: OffsetDateTime,
    ) -> Result<String, InvitationSigningError> {
        if generation < 1 || expires_at <= issued_at {
            return Err(InvitationSigningError::Invalid);
        }
        let key = self
            .keys
            .get(key_id)
            .ok_or(InvitationSigningError::KeyConfiguration)?;
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some(key_id.to_owned());
        header.typ = Some(MEDIA_TYPE.into());
        let issued_at = issued_at.unix_timestamp();
        let claims = SigningClaims {
            iss: ISSUER.into(),
            aud: AUDIENCE.into(),
            jti: invitation_id,
            r#gen: generation,
            iat: issued_at,
            nbf: issued_at,
            exp: expires_at.unix_timestamp(),
        };
        encode(&header, &claims, key).map_err(|_| InvitationSigningError::Invalid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRIVATE: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-fixtures/invitation-private.pem"
    ));

    fn fixture_signer(current: &str, retained: bool) -> InvitationSigner {
        let key = EncodingKey::from_ed_pem(PRIVATE).unwrap();
        let mut keys = HashMap::from([(current.to_owned(), key.clone())]);
        if retained {
            keys.insert("old-key".into(), key);
        }
        InvitationSigner { keys }
    }

    #[test]
    fn token_bytes_keep_the_exact_header_and_claim_contract() {
        let token = fixture_signer("test-1", false)
            .sign_with_key_id(
                "test-1",
                Uuid::parse_str("7d91078d-b873-4dd6-b62f-034970fc4651").unwrap(),
                3,
                OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap(),
                OffsetDateTime::from_unix_timestamp(1_700_003_600).unwrap(),
            )
            .unwrap();
        let mut segments = token.split('.');
        let header = segments.next().unwrap();
        let claims = segments.next().unwrap();
        assert_eq!(
            (header, claims),
            (
                "eyJ0eXAiOiJtYi1pbnZpdGF0aW9uK2p3dCIsImFsZyI6IkVkRFNBIiwia2lkIjoidGVzdC0xIn0",
                "eyJpc3MiOiJtYi1jb250cm9sIiwiYXVkIjoibWItaW52aXRhdGlvbiIsImp0aSI6IjdkOTEwNzhkLWI4NzMtNGRkNi1iNjJmLTAzNDk3MGZjNDY1MSIsImdlbiI6MywiaWF0IjoxNzAwMDAwMDAwLCJuYmYiOjE3MDAwMDAwMDAsImV4cCI6MTcwMDAwMzYwMH0"
            )
        );
    }

    #[test]
    fn fixture_token_round_trips_through_the_public_key() {
        let invitation = Uuid::new_v4();
        let issued = OffsetDateTime::now_utc();
        let token = fixture_signer("test-1", false)
            .sign_with_key_id(
                "test-1",
                invitation,
                3,
                issued,
                issued + time::Duration::hours(1),
            )
            .unwrap();
        let public = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test-fixtures/invitation-public.pem"
        ));
        let header = jsonwebtoken::decode_header(&token).unwrap();
        assert_eq!(header.alg, Algorithm::EdDSA);
        assert_eq!(header.kid.as_deref(), Some("test-1"));
        assert_eq!(header.typ.as_deref(), Some(MEDIA_TYPE));

        let key = jsonwebtoken::DecodingKey::from_ed_pem(public).unwrap();
        let mut validation = jsonwebtoken::Validation::new(Algorithm::EdDSA);
        validation.set_issuer(&[ISSUER]);
        validation.set_audience(&[AUDIENCE]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "nbf"]);
        validation.leeway = 30;
        let claims = jsonwebtoken::decode::<SigningClaims>(&token, &key, &validation)
            .unwrap()
            .claims;
        assert_eq!((claims.jti, claims.r#gen), (invitation, 3));
        assert_eq!(claims.iat, claims.nbf);
        assert_eq!(claims.exp - claims.iat, 3_600);
    }

    #[test]
    fn queued_events_use_the_generation_pinned_retained_key() {
        let token = fixture_signer("new-key", true)
            .sign_with_key_id(
                "old-key",
                Uuid::new_v4(),
                1,
                OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap(),
                OffsetDateTime::from_unix_timestamp(1_700_003_600).unwrap(),
            )
            .unwrap();
        assert_eq!(
            jsonwebtoken::decode_header(&token).unwrap().kid.as_deref(),
            Some("old-key")
        );
    }
}
