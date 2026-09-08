//! Shared bounded HTTP transport policy for control-plane applications.
#![deny(missing_docs)]
#![forbid(unsafe_code)]

use std::time::Duration;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

fn bounded_builder(user_agent: &'static str) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(user_agent)
}

/// Starts a client builder for an external HTTP API.
pub fn external_api_builder(user_agent: &'static str) -> reqwest::ClientBuilder {
    bounded_builder(user_agent)
}

/// Starts a client builder for an internal credential-bearing service.
pub fn internal_service_builder(user_agent: &'static str) -> reqwest::ClientBuilder {
    bounded_builder(user_agent).no_proxy()
}
