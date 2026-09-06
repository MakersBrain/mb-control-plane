//! Supervised periodic backup-scheduler runtime.

use std::future::Future;
use std::time::Duration;

use async_trait::async_trait;
use control_domain::IntegrationError;
use control_persistence::W3cTraceContext;
use control_persistence::backup_scheduler::{
    BackupPersistenceError, BackupSchedulerPersistence, RehearsalClaim, RehearsalResult,
};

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
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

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
