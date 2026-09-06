use std::time::Duration;

use control_persistence::backup_scheduler::{
    BackupSchedulerPersistence, RehearsalClaim, RehearsalResult,
};
use reqwest::header::{AUTHORIZATION, HeaderValue};
use serde_json::json;
use url::Url;
use uuid::Uuid;

use crate::backup_scheduler_config::BackupSchedulerConfig;
use control_domain::IntegrationError;

/// Root composition adapter for the package-owned backup scheduler.
pub struct BackupScheduler {
    persistence: BackupSchedulerPersistence,
    driver_client: reqwest::Client,
    driver_url: Url,
    driver_authorization: HeaderValue,
}

impl BackupScheduler {
    /// Constructs concrete persistence and authenticated driver capabilities.
    pub async fn connect(config: &BackupSchedulerConfig) -> anyhow::Result<Self> {
        let store = control_persistence::Store::connect(config.database_url()).await?;
        let driver_client = crate::integrations::deployment_driver::client(
            Duration::from_secs(900),
            config.driver_socket(),
        )?;
        let mut driver_authorization =
            HeaderValue::from_str(&format!("Bearer {}", config.driver_token()))?;
        driver_authorization.set_sensitive(true);
        Ok(Self {
            persistence: BackupSchedulerPersistence::new(store, Uuid::new_v4()),
            driver_client,
            driver_url: config.driver_url().clone(),
            driver_authorization,
        })
    }
}

#[async_trait::async_trait]
impl control_worker::backup_scheduler::RehearsalEffects for BackupScheduler {
    fn trace_context(&self) -> control_persistence::W3cTraceContext {
        crate::telemetry::current_trace_context()
    }

    async fn rehearse(&self, claim: &RehearsalClaim) -> Result<RehearsalResult, IntegrationError> {
        let url = self
            .driver_url
            .join(&format!("/v1/tenants/{}/rehearse", claim.workshop_id))
            .map_err(|_| IntegrationError::ContractDrift)?;
        let request = crate::integrations::deployment_driver::traced(
            self.driver_client
                .post(url)
                .header(AUTHORIZATION, self.driver_authorization.clone())
                .header(
                    "idempotency-key",
                    format!("rehearsal:{}", claim.rehearsal_id),
                )
                .json(&json!({"recovery_point_id":claim.recovery_point_id})),
        )
        .send()
        .await;
        Ok(match request {
            Ok(response) if response.status().is_success() => RehearsalResult {
                succeeded: true,
                safe_error: None,
                retryable: false,
            },
            Ok(response) => RehearsalResult {
                succeeded: false,
                safe_error: Some("driver_rejected"),
                retryable: response.status().is_server_error()
                    || response.status() == reqwest::StatusCode::REQUEST_TIMEOUT
                    || response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS,
            },
            Err(_) => RehearsalResult {
                succeeded: false,
                safe_error: Some("driver_unavailable"),
                retryable: true,
            },
        })
    }
}

#[async_trait::async_trait]
impl control_worker::backup_scheduler::BackupSchedulerRuntime for BackupScheduler {
    type Error = control_worker::backup_scheduler::BackupSchedulerError;

    async fn schedule_due_backups(&self) -> Result<usize, Self::Error> {
        control_worker::backup_scheduler::schedule_due_backups(&self.persistence, self).await
    }

    async fn rehearse_due_recoveries(&self) -> Result<usize, Self::Error> {
        control_worker::backup_scheduler::rehearse_due_recoveries(&self.persistence, self).await
    }

    fn error_class(error: &Self::Error) -> &'static str {
        match error {
            control_worker::backup_scheduler::BackupSchedulerError::Persistence => {
                "backup_persistence_unavailable"
            }
            control_worker::backup_scheduler::BackupSchedulerError::Driver => {
                "backup_driver_unavailable"
            }
        }
    }
}
