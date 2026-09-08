//! Supervised periodic backup-scheduler runtime.

use std::future::Future;
use std::path::PathBuf;
use std::time::Duration;

use async_trait::async_trait;
use control_domain::IntegrationError;
use control_persistence::W3cTraceContext;
use control_persistence::backup_scheduler::{
    BackupPersistenceError, BackupSchedulerPersistence, RehearsalClaim, RehearsalResult,
};
use control_runtime_secrets::{SecretResolutionError, SecretString};
use reqwest::header::{AUTHORIZATION, HeaderValue};
use serde_json::json;
use url::Url;
use uuid::Uuid;

const DEFAULT_INTERVAL: Duration = Duration::from_secs(3_600);
const MIN_INTERVAL_SECONDS: u64 = 60;
const MAX_INTERVAL_SECONDS: u64 = 86_400;

/// Validated startup configuration for the backup scheduler.
///
/// This type intentionally has no `Debug` implementation and is consumed when
/// the authenticated runtime is constructed.
pub struct BackupSchedulerConfig {
    database_url: SecretString,
    release_id: String,
    enabled: bool,
    interval: Duration,
    driver_url: Url,
    driver_token: SecretString,
    driver_socket: Option<PathBuf>,
}

/// Bounded backup-scheduler configuration failure.
#[derive(Debug, thiserror::Error)]
pub enum BackupSchedulerConfigError {
    /// A named setting is absent.
    #[error("backup scheduler setting {0} is required")]
    Missing(&'static str),
    /// A named setting is malformed.
    #[error("backup scheduler setting {0} is invalid")]
    Invalid(&'static str),
    /// A mounted secret or ordinary setting could not be resolved safely.
    #[error("backup scheduler configuration could not be resolved")]
    Resolution(#[source] SecretResolutionError),
}

impl BackupSchedulerConfig {
    /// Resolves and validates the exact deployed scheduler configuration.
    pub fn from_environment() -> Result<Self, BackupSchedulerConfigError> {
        Self::from_lookups(
            &|name| {
                control_runtime_secrets::configuration(name)
                    .map_err(BackupSchedulerConfigError::Resolution)
            },
            &|name| {
                control_runtime_secrets::environment(name)
                    .map_err(BackupSchedulerConfigError::Resolution)
            },
        )
    }

    fn from_lookups(
        configuration: &dyn Fn(&'static str) -> Result<Option<String>, BackupSchedulerConfigError>,
        secret: &dyn Fn(&'static str) -> Result<Option<String>, BackupSchedulerConfigError>,
    ) -> Result<Self, BackupSchedulerConfigError> {
        let database_url = required(secret, "CONTROL_DATABASE_URL")?;
        validate_database_url(&database_url)?;
        let release_id = required(configuration, "CONTROL_RELEASE_ID")?;
        validate_release_id(&release_id)?;
        let enabled = optional(configuration, "CONTROL_BACKUP_SCHEDULER_ENABLED")?
            .map(|value| parse_boolean(&value))
            .transpose()?
            .unwrap_or(false);
        let interval = optional(configuration, "CONTROL_BACKUP_INTERVAL_SECONDS")?
            .map(|value| parse_interval(&value))
            .transpose()?
            .unwrap_or(DEFAULT_INTERVAL);
        let driver_url =
            parse_driver_url(&required(configuration, "CONTROL_DEPLOYMENT_DRIVER_URL")?)?;
        let driver_token = required(secret, "CONTROL_DEPLOYMENT_DRIVER_TOKEN")?;
        let driver_socket =
            optional(configuration, "CONTROL_DEPLOYMENT_DRIVER_SOCKET")?.map(PathBuf::from);
        if driver_socket
            .as_ref()
            .is_some_and(|path| !path.is_absolute())
        {
            return Err(BackupSchedulerConfigError::Invalid(
                "CONTROL_DEPLOYMENT_DRIVER_SOCKET",
            ));
        }
        Ok(Self {
            database_url: SecretString::new(database_url),
            release_id,
            enabled,
            interval,
            driver_url,
            driver_token: SecretString::new(driver_token),
            driver_socket,
        })
    }

    /// Returns the validated immutable release identity.
    #[must_use]
    pub fn release_id(&self) -> &str {
        &self.release_id
    }

    /// Returns whether periodic scheduling is enabled.
    #[must_use]
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Returns the validated scheduler interval.
    #[must_use]
    pub fn interval(&self) -> Duration {
        self.interval
    }
}

/// Concrete scheduler-runtime construction failure.
#[derive(Debug, thiserror::Error)]
pub enum BackupSchedulerStartupError {
    /// PostgreSQL could not be connected.
    #[error("backup scheduler database connection failed")]
    Database(#[source] control_persistence::PersistenceError),
    /// The bearer token cannot be represented as an HTTP header.
    #[error("backup scheduler driver authorization is invalid")]
    Authorization,
    /// The bounded reusable HTTP transport could not be constructed.
    #[error("backup scheduler driver transport could not be constructed")]
    Transport(#[source] reqwest::Error),
}

/// Concrete package-owned backup scheduler.
pub struct BackupScheduler {
    persistence: BackupSchedulerPersistence,
    driver_client: reqwest::Client,
    driver_url: Url,
    driver_authorization: HeaderValue,
    trace_context: fn() -> W3cTraceContext,
}

impl BackupScheduler {
    /// Consumes startup secrets and constructs reusable database and HTTP capabilities.
    pub async fn connect(
        config: BackupSchedulerConfig,
        trace_context: fn() -> W3cTraceContext,
    ) -> Result<Self, BackupSchedulerStartupError> {
        let store =
            control_persistence::Store::connect(&config.database_url.expose_for_construction())
                .await
                .map_err(BackupSchedulerStartupError::Database)?;
        let mut authorization = HeaderValue::from_str(&format!(
            "Bearer {}",
            config.driver_token.expose_for_construction()
        ))
        .map_err(|_| BackupSchedulerStartupError::Authorization)?;
        authorization.set_sensitive(true);
        let mut builder = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(900))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .user_agent("mb-control-plane/deployment-driver");
        if let Some(socket) = config.driver_socket.as_deref() {
            builder = builder.unix_socket(socket);
        }
        let driver_client = builder
            .build()
            .map_err(BackupSchedulerStartupError::Transport)?;
        Ok(Self {
            persistence: BackupSchedulerPersistence::new(store, Uuid::new_v4()),
            driver_client,
            driver_url: config.driver_url,
            driver_authorization: authorization,
            trace_context,
        })
    }
}

/// Application-level backup scheduling failure.
#[derive(Debug, thiserror::Error)]
pub enum BackupSchedulerError {
    /// Durable admission or claim persistence failed.
    #[error("backup scheduling persistence failed")]
    Persistence,
    /// The deployment driver effect failed.
    #[error("backup rehearsal driver failed")]
    Driver,
}

fn persistence(_: BackupPersistenceError) -> BackupSchedulerError {
    BackupSchedulerError::Persistence
}

/// Narrow external-effect port for recovery rehearsal.
#[async_trait]
pub trait RehearsalEffects: Sync {
    /// Captures the current trace carrier for newly admitted durable work.
    fn trace_context(&self) -> W3cTraceContext;
    /// Runs one claimed recovery rehearsal and classifies the safe result.
    async fn rehearse(&self, claim: &RehearsalClaim) -> Result<RehearsalResult, IntegrationError>;
}

#[async_trait]
impl RehearsalEffects for BackupScheduler {
    fn trace_context(&self) -> W3cTraceContext {
        (self.trace_context)()
    }

    async fn rehearse(&self, claim: &RehearsalClaim) -> Result<RehearsalResult, IntegrationError> {
        let trace = (self.trace_context)();
        let request = send_rehearsal(
            &self.driver_client,
            &self.driver_url,
            &self.driver_authorization,
            &trace,
            claim,
        )
        .await?;
        Ok(request)
    }
}

async fn send_rehearsal(
    client: &reqwest::Client,
    base_url: &Url,
    authorization: &HeaderValue,
    trace: &W3cTraceContext,
    claim: &RehearsalClaim,
) -> Result<RehearsalResult, IntegrationError> {
    let url = base_url
        .join(&format!("/v1/tenants/{}/rehearse", claim.workshop_id))
        .map_err(|_| IntegrationError::ContractDrift)?;
    let request = crate::outbound_http::inject_reported_trace_context(
        client
            .post(url)
            .header(AUTHORIZATION, authorization.clone())
            .header(
                "idempotency-key",
                format!("rehearsal:{}", claim.rehearsal_id),
            )
            .json(&json!({"recovery_point_id":claim.recovery_point_id})),
        trace,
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

/// Discovers, revalidates, and atomically admits all due nightly backups.
pub async fn schedule_due_backups(
    persistence_capability: &BackupSchedulerPersistence,
    effects: &impl RehearsalEffects,
) -> Result<usize, BackupSchedulerError> {
    let due = persistence_capability
        .due_backups()
        .await
        .map_err(persistence)?;
    tracing::info!(
        discovered = due.len(),
        "nightly backup candidates discovered"
    );
    let mut scheduled = 0;
    for candidate in due {
        if persistence_capability
            .admit_backup(candidate, effects.trace_context())
            .await
            .map_err(persistence)?
        {
            scheduled += 1;
        }
    }
    Ok(scheduled)
}

/// Claims and executes bounded retry-first monthly recovery rehearsals.
pub async fn rehearse_due_recoveries<E: RehearsalEffects>(
    persistence_capability: &BackupSchedulerPersistence,
    effects: &E,
) -> Result<usize, BackupSchedulerError> {
    let mut claims = Vec::new();
    let retries = persistence_capability
        .rehearsal_retries()
        .await
        .map_err(persistence)?;
    tracing::info!(
        discovered = retries.len(),
        "recovery rehearsal retries discovered"
    );
    for candidate in retries {
        if let Some(claim) = persistence_capability
            .claim_rehearsal(candidate)
            .await
            .map_err(persistence)?
        {
            claims.push(claim);
        }
    }
    let remaining = 20_i64.saturating_sub(
        i64::try_from(claims.len()).map_err(|_| BackupSchedulerError::Persistence)?,
    );
    let due = persistence_capability
        .due_rehearsals(remaining)
        .await
        .map_err(persistence)?;
    tracing::info!(discovered = due.len(), "new recovery rehearsals discovered");
    for candidate in due {
        if let Some(claim) = persistence_capability
            .claim_rehearsal(candidate)
            .await
            .map_err(persistence)?
        {
            claims.push(claim);
        }
    }
    let completed = claims.len();
    for claim in claims {
        let result = effects
            .rehearse(&claim)
            .await
            .map_err(|_| BackupSchedulerError::Driver)?;
        persistence_capability
            .complete_rehearsal(claim, result)
            .await
            .map_err(persistence)?;
    }
    Ok(completed)
}

/// Bounded scheduling capabilities used by the package-owned loop.
#[async_trait]
pub trait BackupSchedulerRuntime: Sync {
    /// Runtime-specific error type, retained only long enough to classify safely.
    type Error: Send;

    /// Admits all currently due backup operations.
    async fn schedule_due_backups(&self) -> Result<usize, Self::Error>;
    /// Admits all currently due recovery rehearsals.
    async fn rehearse_due_recoveries(&self) -> Result<usize, Self::Error>;
    /// Returns a stable non-sensitive class for one scheduling failure.
    fn error_class(error: &Self::Error) -> &'static str;
}

#[async_trait]
impl BackupSchedulerRuntime for BackupScheduler {
    type Error = BackupSchedulerError;

    async fn schedule_due_backups(&self) -> Result<usize, Self::Error> {
        schedule_due_backups(&self.persistence, self).await
    }

    async fn rehearse_due_recoveries(&self) -> Result<usize, Self::Error> {
        rehearse_due_recoveries(&self.persistence, self).await
    }

    fn error_class(error: &Self::Error) -> &'static str {
        match error {
            BackupSchedulerError::Persistence => "backup_persistence_unavailable",
            BackupSchedulerError::Driver => "backup_driver_unavailable",
        }
    }
}

fn required(
    lookup: &dyn Fn(&'static str) -> Result<Option<String>, BackupSchedulerConfigError>,
    name: &'static str,
) -> Result<String, BackupSchedulerConfigError> {
    lookup(name)?
        .filter(|value| !value.trim().is_empty())
        .ok_or(BackupSchedulerConfigError::Missing(name))
}

fn optional(
    lookup: &dyn Fn(&'static str) -> Result<Option<String>, BackupSchedulerConfigError>,
    name: &'static str,
) -> Result<Option<String>, BackupSchedulerConfigError> {
    Ok(lookup(name)?.filter(|value| !value.trim().is_empty()))
}

fn validate_database_url(value: &str) -> Result<(), BackupSchedulerConfigError> {
    let url = Url::parse(value)
        .map_err(|_| BackupSchedulerConfigError::Invalid("CONTROL_DATABASE_URL"))?;
    if !matches!(url.scheme(), "postgres" | "postgresql") || url.host_str().is_none() {
        return Err(BackupSchedulerConfigError::Invalid("CONTROL_DATABASE_URL"));
    }
    Ok(())
}

fn validate_release_id(value: &str) -> Result<(), BackupSchedulerConfigError> {
    if !(1..=200).contains(&value.len()) || !value.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(BackupSchedulerConfigError::Invalid("CONTROL_RELEASE_ID"));
    }
    Ok(())
}

fn parse_boolean(value: &str) -> Result<bool, BackupSchedulerConfigError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(BackupSchedulerConfigError::Invalid(
            "CONTROL_BACKUP_SCHEDULER_ENABLED",
        )),
    }
}

fn parse_interval(value: &str) -> Result<Duration, BackupSchedulerConfigError> {
    let seconds = value
        .trim()
        .parse::<u64>()
        .map_err(|_| BackupSchedulerConfigError::Invalid("CONTROL_BACKUP_INTERVAL_SECONDS"))?;
    if !(MIN_INTERVAL_SECONDS..=MAX_INTERVAL_SECONDS).contains(&seconds) {
        return Err(BackupSchedulerConfigError::Invalid(
            "CONTROL_BACKUP_INTERVAL_SECONDS",
        ));
    }
    Ok(Duration::from_secs(seconds))
}

fn parse_driver_url(value: &str) -> Result<Url, BackupSchedulerConfigError> {
    let mut url = Url::parse(value)
        .map_err(|_| BackupSchedulerConfigError::Invalid("CONTROL_DEPLOYMENT_DRIVER_URL"))?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(BackupSchedulerConfigError::Invalid(
            "CONTROL_DEPLOYMENT_DRIVER_URL",
        ));
    }
    let normalized = url.path().trim_end_matches('/').to_owned();
    url.set_path(if normalized.is_empty() {
        "/"
    } else {
        &normalized
    });
    Ok(url)
}

/// Stable scheduler supervision failures.
#[derive(Debug, thiserror::Error)]
pub enum BackupSchedulerRunError {
    /// Shutdown signal registration or delivery failed.
    #[error("backup scheduler shutdown signal failed")]
    ShutdownSignal,
}

/// Runs periodic backup admission until supervised shutdown.
///
/// Each iteration completes both admissions before waiting. No task is spawned,
/// so shutdown cannot leave scheduling work running outside this scope.
pub async fn run<R, S>(
    runtime: &R,
    enabled: bool,
    interval: Duration,
    shutdown: S,
) -> Result<(), BackupSchedulerRunError>
where
    R: BackupSchedulerRuntime,
    S: Future<Output = Result<(), ()>>,
{
    if !enabled {
        tracing::info!("nightly workshop backup scheduling is disabled");
    }
    tokio::pin!(shutdown);
    loop {
        if enabled && let Err(error) = runtime.schedule_due_backups().await {
            tracing::error!(
                error_class = R::error_class(&error),
                "nightly backup scheduling failed"
            );
        }
        if enabled && let Err(error) = runtime.rehearse_due_recoveries().await {
            tracing::error!(
                error_class = R::error_class(&error),
                "monthly recovery rehearsal scheduling failed"
            );
        }
        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            result = &mut shutdown => return result.map_err(|()| BackupSchedulerRunError::ShutdownSignal),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use wiremock::matchers::{body_json, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn load(
        values: &[(&'static str, &str)],
    ) -> Result<BackupSchedulerConfig, BackupSchedulerConfigError> {
        let values = values.iter().copied().collect::<HashMap<_, _>>();
        BackupSchedulerConfig::from_lookups(
            &|name| Ok(values.get(name).map(|value| (*value).to_owned())),
            &|name| Ok(values.get(name).map(|value| (*value).to_owned())),
        )
    }

    fn required_values() -> Vec<(&'static str, &'static str)> {
        vec![
            (
                "CONTROL_DATABASE_URL",
                "postgresql://backup:secret@db/control",
            ),
            ("CONTROL_RELEASE_ID", "sha256:release-1"),
            ("CONTROL_DEPLOYMENT_DRIVER_URL", "http://driver:8080"),
            ("CONTROL_DEPLOYMENT_DRIVER_TOKEN", "driver-secret"),
        ]
    }

    #[test]
    fn configuration_defaults_and_optional_values_are_strict() {
        let config = load(&required_values()).unwrap();
        assert!(!config.enabled());
        assert_eq!(config.interval(), Duration::from_secs(3_600));
        assert_eq!(config.driver_url.as_str(), "http://driver:8080/");
        assert_eq!(config.driver_socket, None);

        for (name, value) in [
            ("CONTROL_BACKUP_SCHEDULER_ENABLED", "yes"),
            ("CONTROL_BACKUP_INTERVAL_SECONDS", "59"),
            ("CONTROL_BACKUP_INTERVAL_SECONDS", "86401"),
            ("CONTROL_BACKUP_INTERVAL_SECONDS", "not-a-number"),
            ("CONTROL_DEPLOYMENT_DRIVER_SOCKET", "relative.sock"),
        ] {
            let mut invalid = required_values();
            invalid.push((name, value));
            assert!(load(&invalid).is_err(), "{name}={value} must be rejected");
        }
    }

    #[test]
    fn configuration_requires_valid_urls_release_and_secrets() {
        for name in [
            "CONTROL_DATABASE_URL",
            "CONTROL_RELEASE_ID",
            "CONTROL_DEPLOYMENT_DRIVER_URL",
            "CONTROL_DEPLOYMENT_DRIVER_TOKEN",
        ] {
            let mut missing = required_values();
            missing.retain(|(existing, _)| *existing != name);
            assert!(
                matches!(load(&missing), Err(BackupSchedulerConfigError::Missing(missing_name)) if missing_name == name)
            );
        }
        for (name, value) in [
            ("CONTROL_DATABASE_URL", "https://db/control"),
            ("CONTROL_DEPLOYMENT_DRIVER_URL", "ftp://driver/archive"),
            ("CONTROL_DEPLOYMENT_DRIVER_URL", "http://user:pass@driver"),
            ("CONTROL_RELEASE_ID", "release with spaces"),
        ] {
            let mut invalid = required_values();
            invalid.retain(|(existing, _)| *existing != name);
            invalid.push((name, value));
            assert!(load(&invalid).is_err(), "{name}={value} must be rejected");
        }
    }

    #[test]
    fn configuration_ownership_matches_the_deployment_contract() {
        let specification: serde_json::Value =
            serde_json::from_str(include_str!("../../../deploy/configuration-spec.json")).unwrap();
        let required = specification["required_environment"]["backup_scheduler"]
            .as_array()
            .unwrap();
        for name in [
            "CONTROL_DATABASE_URL",
            "CONTROL_RELEASE_ID",
            "CONTROL_DEPLOYMENT_DRIVER_URL",
            "CONTROL_DEPLOYMENT_DRIVER_TOKEN",
        ] {
            assert!(required.iter().any(|entry| entry == name));
        }
        let runtime = specification["runtime_environment"]["backup-scheduler"]["variables"]
            .as_array()
            .unwrap();
        for name in [
            "CONTROL_BACKUP_INTERVAL_SECONDS",
            "CONTROL_BACKUP_SCHEDULER_ENABLED",
        ] {
            assert!(runtime.iter().any(|entry| entry == name));
        }
    }

    #[tokio::test]
    async fn rehearsal_transport_preserves_auth_identity_body_trace_and_status_policy() {
        let server = MockServer::start().await;
        let claim = RehearsalClaim {
            rehearsal_id: Uuid::new_v4(),
            workshop_id: Uuid::new_v4(),
            recovery_point_id: Uuid::new_v4(),
            lease_token: Uuid::new_v4(),
            attempt: 1,
            max_attempts: 3,
        };
        Mock::given(method("POST"))
            .and(path(format!("/v1/tenants/{}/rehearse", claim.workshop_id)))
            .and(header("authorization", "Bearer scheduler-test"))
            .and(header(
                "idempotency-key",
                format!("rehearsal:{}", claim.rehearsal_id),
            ))
            .and(header(
                "traceparent",
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            ))
            .and(body_json(
                json!({"recovery_point_id":claim.recovery_point_id}),
            ))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        let mut authorization = HeaderValue::from_static("Bearer scheduler-test");
        authorization.set_sensitive(true);
        let result = send_rehearsal(
            &reqwest::Client::new(),
            &Url::parse(&server.uri()).unwrap(),
            &authorization,
            &W3cTraceContext {
                trace_parent: Some(
                    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".into(),
                ),
                trace_state: None,
            },
            &claim,
        )
        .await
        .unwrap();
        assert_eq!(
            result,
            RehearsalResult {
                succeeded: true,
                safe_error: None,
                retryable: false,
            }
        );

        for (status, retryable) in [(400, false), (429, true), (503, true)] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(status))
                .expect(1)
                .mount(&server)
                .await;
            let result = send_rehearsal(
                &reqwest::Client::new(),
                &Url::parse(&server.uri()).unwrap(),
                &authorization,
                &W3cTraceContext::default(),
                &claim,
            )
            .await
            .unwrap();
            assert_eq!(
                result,
                RehearsalResult {
                    succeeded: false,
                    safe_error: Some("driver_rejected"),
                    retryable,
                }
            );
        }
    }

    struct RecordingScheduler {
        backups: AtomicUsize,
        rehearsals: AtomicUsize,
    }

    #[async_trait]
    impl BackupSchedulerRuntime for RecordingScheduler {
        type Error = &'static str;

        async fn schedule_due_backups(&self) -> Result<usize, Self::Error> {
            self.backups.fetch_add(1, Ordering::SeqCst);
            Ok(1)
        }

        async fn rehearse_due_recoveries(&self) -> Result<usize, Self::Error> {
            self.rehearsals.fetch_add(1, Ordering::SeqCst);
            Ok(1)
        }

        fn error_class(_error: &Self::Error) -> &'static str {
            "recording"
        }
    }

    #[tokio::test]
    async fn shutdown_is_observed_after_the_ordered_iteration() {
        let runtime = RecordingScheduler {
            backups: AtomicUsize::new(0),
            rehearsals: AtomicUsize::new(0),
        };
        run(&runtime, true, Duration::from_secs(60), async { Ok(()) })
            .await
            .expect("clean shutdown");
        assert_eq!(runtime.backups.load(Ordering::SeqCst), 1);
        assert_eq!(runtime.rehearsals.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn disabled_scheduler_performs_no_admission() {
        let runtime = RecordingScheduler {
            backups: AtomicUsize::new(0),
            rehearsals: AtomicUsize::new(0),
        };
        run(&runtime, false, Duration::from_secs(60), async { Ok(()) })
            .await
            .expect("clean shutdown");
        assert_eq!(runtime.backups.load(Ordering::SeqCst), 0);
        assert_eq!(runtime.rehearsals.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn signal_failure_is_process_failure_after_the_iteration() {
        let runtime = RecordingScheduler {
            backups: AtomicUsize::new(0),
            rehearsals: AtomicUsize::new(0),
        };
        assert!(matches!(
            run(&runtime, true, Duration::from_secs(60), async { Err(()) }).await,
            Err(BackupSchedulerRunError::ShutdownSignal)
        ));
        assert_eq!(runtime.backups.load(Ordering::SeqCst), 1);
        assert_eq!(runtime.rehearsals.load(Ordering::SeqCst), 1);
    }
}
