//! Periodic admission of nightly workshop backups.
//!
//! The scheduler runs inside the worker process. Each pass admits the due
//! backups as durable `tenant-lifecycle` operations; the lifecycle queue then
//! asks the driver to take them. Recovery rehearsals are a manual operator
//! drill, so the scheduler does not run them.

use std::future::Future;
use std::time::Duration;

use async_trait::async_trait;
use control_domain::runtime_secrets::SecretResolutionError;
use control_persistence::W3cTraceContext;
use control_persistence::backup_scheduler::{BackupPersistenceError, BackupSchedulerPersistence};
use uuid::Uuid;

const DEFAULT_INTERVAL: Duration = Duration::from_secs(3_600);
const MIN_INTERVAL_SECONDS: u64 = 60;
const MAX_INTERVAL_SECONDS: u64 = 86_400;

/// Validated scheduler settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackupSchedulerConfig {
    enabled: bool,
    interval: Duration,
}

/// Bounded backup-scheduler configuration failure.
#[derive(Debug, thiserror::Error)]
pub enum BackupSchedulerConfigError {
    /// A named setting is malformed.
    #[error("backup scheduler setting {0} is invalid")]
    Invalid(&'static str),
    /// A setting could not be resolved safely.
    #[error("backup scheduler configuration could not be resolved")]
    Resolution(#[source] SecretResolutionError),
}

impl BackupSchedulerConfig {
    /// Resolves `CONTROL_BACKUP_SCHEDULER_ENABLED` (default off) and
    /// `CONTROL_BACKUP_INTERVAL_SECONDS` (default one hour).
    pub fn from_environment() -> Result<Self, BackupSchedulerConfigError> {
        Self::from_lookup(&|name| {
            control_domain::runtime_secrets::configuration(name)
                .map_err(BackupSchedulerConfigError::Resolution)
        })
    }

    fn from_lookup(
        configuration: &dyn Fn(&'static str) -> Result<Option<String>, BackupSchedulerConfigError>,
    ) -> Result<Self, BackupSchedulerConfigError> {
        let optional =
            |name| configuration(name).map(|value| value.filter(|value| !value.trim().is_empty()));
        let enabled = optional("CONTROL_BACKUP_SCHEDULER_ENABLED")?
            .map(|value| parse_boolean(&value))
            .transpose()?
            .unwrap_or(false);
        let interval = optional("CONTROL_BACKUP_INTERVAL_SECONDS")?
            .map(|value| parse_interval(&value))
            .transpose()?
            .unwrap_or(DEFAULT_INTERVAL);
        Ok(Self { enabled, interval })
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

/// Backup scheduler over the worker's database pool.
pub struct BackupScheduler {
    persistence: BackupSchedulerPersistence,
    trace_context: fn() -> W3cTraceContext,
}

impl BackupScheduler {
    /// Builds the scheduler on an already connected store.
    #[must_use]
    pub fn new(store: control_persistence::Store, trace_context: fn() -> W3cTraceContext) -> Self {
        Self {
            persistence: BackupSchedulerPersistence::new(store, Uuid::new_v4()),
            trace_context,
        }
    }
}

/// Application-level backup scheduling failure.
#[derive(Debug, thiserror::Error)]
pub enum BackupSchedulerError {
    /// Durable admission persistence failed.
    #[error("backup scheduling persistence failed")]
    Persistence,
}

fn persistence(_: BackupPersistenceError) -> BackupSchedulerError {
    BackupSchedulerError::Persistence
}

/// Discovers, revalidates, and atomically admits all due nightly backups.
pub async fn schedule_due_backups(
    persistence_capability: &BackupSchedulerPersistence,
    trace_context: fn() -> W3cTraceContext,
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
            .admit_backup(candidate, trace_context())
            .await
            .map_err(persistence)?
        {
            scheduled += 1;
        }
    }
    Ok(scheduled)
}

/// Bounded scheduling capabilities used by the loop.
#[async_trait]
pub trait BackupSchedulerRuntime: Sync {
    /// Runtime-specific error type, retained only long enough to classify safely.
    type Error: Send;

    /// Admits all currently due backup operations.
    async fn schedule_due_backups(&self) -> Result<usize, Self::Error>;
    /// Returns a stable non-sensitive class for one scheduling failure.
    fn error_class(error: &Self::Error) -> &'static str;
}

#[async_trait]
impl BackupSchedulerRuntime for BackupScheduler {
    type Error = BackupSchedulerError;

    async fn schedule_due_backups(&self) -> Result<usize, Self::Error> {
        schedule_due_backups(&self.persistence, self.trace_context).await
    }

    fn error_class(error: &Self::Error) -> &'static str {
        match error {
            BackupSchedulerError::Persistence => "backup_persistence_unavailable",
        }
    }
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

/// Stable scheduler supervision failures.
#[derive(Debug, thiserror::Error)]
pub enum BackupSchedulerRunError {
    /// Shutdown signal registration or delivery failed.
    #[error("backup scheduler shutdown signal failed")]
    ShutdownSignal,
}

/// Runs periodic backup admission until supervised shutdown.
///
/// Each iteration completes before waiting. No task is spawned, so shutdown
/// cannot leave scheduling work running outside this scope.
pub async fn run<R, S>(
    runtime: &R,
    config: BackupSchedulerConfig,
    shutdown: S,
) -> Result<(), BackupSchedulerRunError>
where
    R: BackupSchedulerRuntime,
    S: Future<Output = Result<(), ()>>,
{
    if !config.enabled {
        tracing::info!("nightly workshop backup scheduling is disabled");
    }
    tokio::pin!(shutdown);
    loop {
        if config.enabled
            && let Err(error) = runtime.schedule_due_backups().await
        {
            tracing::error!(
                error_class = R::error_class(&error),
                "nightly backup scheduling failed"
            );
        }
        tokio::select! {
            _ = tokio::time::sleep(config.interval) => {}
            result = &mut shutdown => return result.map_err(|()| BackupSchedulerRunError::ShutdownSignal),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn load(
        values: &[(&'static str, &str)],
    ) -> Result<BackupSchedulerConfig, BackupSchedulerConfigError> {
        let values = values.iter().copied().collect::<HashMap<_, _>>();
        BackupSchedulerConfig::from_lookup(&|name| {
            Ok(values.get(name).map(|value| (*value).to_owned()))
        })
    }

    #[test]
    fn configuration_defaults_and_optional_values_are_strict() {
        let config = load(&[]).unwrap();
        assert!(!config.enabled());
        assert_eq!(config.interval(), Duration::from_secs(3_600));
        let config = load(&[
            ("CONTROL_BACKUP_SCHEDULER_ENABLED", "TRUE"),
            ("CONTROL_BACKUP_INTERVAL_SECONDS", "60"),
        ])
        .unwrap();
        assert!(config.enabled());
        assert_eq!(config.interval(), Duration::from_secs(60));

        for (name, value) in [
            ("CONTROL_BACKUP_SCHEDULER_ENABLED", "yes"),
            ("CONTROL_BACKUP_INTERVAL_SECONDS", "59"),
            ("CONTROL_BACKUP_INTERVAL_SECONDS", "86401"),
            ("CONTROL_BACKUP_INTERVAL_SECONDS", "not-a-number"),
        ] {
            assert!(
                load(&[(name, value)]).is_err(),
                "{name}={value} must be rejected"
            );
        }
    }

    struct RecordingScheduler {
        backups: AtomicUsize,
    }

    #[async_trait]
    impl BackupSchedulerRuntime for RecordingScheduler {
        type Error = &'static str;

        async fn schedule_due_backups(&self) -> Result<usize, Self::Error> {
            self.backups.fetch_add(1, Ordering::SeqCst);
            Ok(1)
        }

        fn error_class(_error: &Self::Error) -> &'static str {
            "recording"
        }
    }

    fn config(enabled: bool) -> BackupSchedulerConfig {
        BackupSchedulerConfig {
            enabled,
            interval: Duration::from_secs(60),
        }
    }

    #[tokio::test]
    async fn shutdown_is_observed_after_the_iteration() {
        let runtime = RecordingScheduler {
            backups: AtomicUsize::new(0),
        };
        run(&runtime, config(true), async { Ok(()) })
            .await
            .expect("clean shutdown");
        assert_eq!(runtime.backups.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn disabled_scheduler_performs_no_admission() {
        let runtime = RecordingScheduler {
            backups: AtomicUsize::new(0),
        };
        run(&runtime, config(false), async { Ok(()) })
            .await
            .expect("clean shutdown");
        assert_eq!(runtime.backups.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn signal_failure_is_process_failure_after_the_iteration() {
        let runtime = RecordingScheduler {
            backups: AtomicUsize::new(0),
        };
        assert!(matches!(
            run(&runtime, config(true), async { Err(()) }).await,
            Err(BackupSchedulerRunError::ShutdownSignal)
        ));
        assert_eq!(runtime.backups.load(Ordering::SeqCst), 1);
    }
}
