//! OIDC client provisioning policy for tenant services.

use async_trait::async_trait;
use serde_json::{Value, json};
use thiserror::Error;
use url::Url;

/// A bounded response returned by the Rauthy administration transport.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcResponse {
    /// HTTP status code.
    pub status: u16,
    /// Response body, bounded by the transport adapter.
    pub body: Vec<u8>,
}

/// Transport required by the OIDC provisioning policy.
#[async_trait]
pub trait OidcTransport: Send + Sync {
    /// Fetch an existing client.
    async fn get(&self, url: &str) -> Result<OidcResponse, String>;
    /// Create a client with a JSON body.
    async fn post_json(&self, url: &str, body: Value) -> Result<OidcResponse, String>;
    /// Replace a client with a JSON body.
    async fn put_json(&self, url: &str, body: Value) -> Result<OidcResponse, String>;
}

/// OIDC client provisioning failure.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum OidcError {
    /// The transport failed.
    #[error("Rauthy transport failed: {0}")]
    Transport(String),
    /// Rauthy returned an unexpected status.
    #[error("Rauthy {operation} returned HTTP {status}")]
    Status {
        /// Operation that returned the status.
        operation: &'static str,
        /// HTTP status code.
        status: u16,
    },
    /// A configured redirect URL was invalid.
    #[error("OIDC redirect URL is invalid")]
    RedirectUrl,
    /// Rauthy returned an invalid client secret.
    #[error("Rauthy did not return a client secret")]
    MissingSecret,
    /// Rauthy returned an oversized response.
    #[error("Rauthy response exceeded its bound")]
    ResponseTooLarge,
    /// Rauthy returned malformed JSON.
    #[error("Rauthy returned malformed JSON")]
    InvalidJson,
}

const MAX_RESPONSE_BYTES: usize = 65_536;

/// Ensure the Odoo and optional Paperless clients for one tenant.
pub async fn ensure_clients<T: OidcTransport>(
    transport: &T,
    admin_url: &str,
    tenant_key: &str,
    odoo_origin: &str,
    paperless_origin: Option<&str>,
) -> Result<(String, Option<(String, String)>), OidcError> {
    let odoo_id = format!("mb-odoo-{tenant_key}");
    ensure_client(
        transport,
        admin_url,
        &odoo_id,
        "MakersBrain Odoo",
        false,
        &format!("{odoo_origin}/auth_oauth/signin"),
        &format!("{odoo_origin}/web/login"),
    )
    .await?;

    let Some(paperless_origin) = paperless_origin else {
        return Ok((odoo_id, None));
    };
    let paperless_id = format!("mb-paperless-{tenant_key}");
    ensure_client(
        transport,
        admin_url,
        &paperless_id,
        "MakersBrain Documents",
        true,
        &format!("{paperless_origin}/accounts/oidc/rauthy/login/callback/"),
        &format!("{paperless_origin}/"),
    )
    .await?;
    let response = transport
        .post_json(
            &format!("{admin_url}/clients/{paperless_id}/secret"),
            json!({}),
        )
        .await
        .map_err(OidcError::Transport)?;
    ensure_success("secret endpoint", &response)?;
    let body = bounded_body(response.body)?;
    let value: Value = serde_json::from_slice(&body).map_err(|_| OidcError::InvalidJson)?;
    let secret = value
        .get("secret")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or(OidcError::MissingSecret)?;
    Ok((odoo_id, Some((paperless_id, secret))))
}

async fn ensure_client<T: OidcTransport>(
    transport: &T,
    admin_url: &str,
    id: &str,
    name: &str,
    confidential: bool,
    redirect: &str,
    logout: &str,
) -> Result<(), OidcError> {
    let endpoint = format!("{admin_url}/clients/{id}");
    let response = transport
        .get(&endpoint)
        .await
        .map_err(OidcError::Transport)?;
    if response.status == 404 {
        let response = transport
            .post_json(
                &format!("{admin_url}/clients"),
                json!({"id":id,"name":name,"confidential":confidential,"redirect_uris":[redirect],"post_logout_redirect_uris":[logout]}),
            )
            .await
            .map_err(OidcError::Transport)?;
        ensure_success("client create", &response)?;
    } else if response.status / 100 != 2 {
        return Err(OidcError::Status {
            operation: "client lookup",
            status: response.status,
        });
    }
    let origin = Url::parse(redirect)
        .map_err(|_| OidcError::RedirectUrl)?
        .origin()
        .ascii_serialization();
    let response = transport
        .put_json(
            &endpoint,
            json!({
                "name":name,"confidential":confidential,"redirect_uris":[redirect],
                "post_logout_redirect_uris":[logout],"allowed_origins":[origin],"enabled":true,
                "flows_enabled":["authorization_code","refresh_token"],"access_token_alg":"RS256",
                "id_token_alg":"RS256","auth_code_lifetime":60,"access_token_lifetime":300,
                "scopes":["openid","profile","email"],"default_scopes":["openid","profile","email"],
                "challenges":["S256"],"force_mfa":false,"client_uri":origin,
                "contacts":null,"backchannel_logout_uri":null,"restrict_group_prefix":null,
                "claims":null,"claims_at_root":false,"allowed_resources":null,"default_aud":null,"scim":null
            }),
        )
        .await
        .map_err(OidcError::Transport)?;
    ensure_success("client update", &response)
}

fn ensure_success(operation: &'static str, response: &OidcResponse) -> Result<(), OidcError> {
    if response.status / 100 == 2 {
        Ok(())
    } else {
        Err(OidcError::Status {
            operation,
            status: response.status,
        })
    }
}

fn bounded_body(body: Vec<u8>) -> Result<Vec<u8>, OidcError> {
    if body.len() > MAX_RESPONSE_BYTES {
        Err(OidcError::ResponseTooLarge)
    } else {
        Ok(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Fake(Arc<Mutex<Vec<(String, String)>>>, Vec<OidcResponse>);

    #[async_trait]
    impl OidcTransport for Fake {
        async fn get(&self, url: &str) -> Result<OidcResponse, String> {
            self.0.lock().unwrap().push(("GET".into(), url.into()));
            Ok(self.1.first().cloned().unwrap_or(OidcResponse {
                status: 404,
                body: vec![],
            }))
        }
        async fn post_json(&self, url: &str, _: Value) -> Result<OidcResponse, String> {
            self.0.lock().unwrap().push(("POST".into(), url.into()));
            Ok(self.1.get(1).cloned().unwrap_or(OidcResponse {
                status: 201,
                body: br#"{"secret":"s"}"#.to_vec(),
            }))
        }
        async fn put_json(&self, url: &str, _: Value) -> Result<OidcResponse, String> {
            self.0.lock().unwrap().push(("PUT".into(), url.into()));
            Ok(self.1.get(2).cloned().unwrap_or(OidcResponse {
                status: 200,
                body: vec![],
            }))
        }
    }

    #[tokio::test]
    async fn provisions_odoo_without_paperless() {
        let fake = Fake::default();
        let result = ensure_clients(
            &fake,
            "https://auth.example",
            "tenant",
            "https://odoo.example",
            None,
        )
        .await
        .unwrap();
        assert_eq!(result, ("mb-odoo-tenant".into(), None));
        assert_eq!(fake.0.lock().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn rejects_missing_paperless_secret() {
        let fake = Fake(
            Arc::default(),
            vec![
                OidcResponse {
                    status: 404,
                    body: vec![],
                },
                OidcResponse {
                    status: 201,
                    body: br#"{"secret":""}"#.to_vec(),
                },
                OidcResponse {
                    status: 200,
                    body: vec![],
                },
            ],
        );
        let error = ensure_clients(
            &fake,
            "https://auth.example",
            "tenant",
            "https://odoo.example",
            Some("https://docs.example"),
        )
        .await
        .unwrap_err();
        assert_eq!(error, OidcError::MissingSecret);
    }
}
