//! Structured ownership and draining for deployment-driver tasks.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};

use thiserror::Error;
use tokio::sync::Mutex;
use tokio::task::JoinSet;

const ACCEPTING: u8 = 0;
const DRAINING: u8 = 1;
const STOPPED: u8 = 2;

/// Stable bounded task classifications used in tracing and metrics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverTaskKind {
    /// Full route-set publication or recovery.
    RouteSet,
    /// Release overlay publication or recovery.
    Release,
    /// Periodic immutable-generation retention.
    Retention,
    /// Safety cleanup that remains owned during drain.
    SafetyCleanup,
}

/// Bounded task failure containing no provider payload.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[error("driver task failed in class {class}")]
pub struct DriverTaskFailure {
    class: &'static str,
}

impl DriverTaskFailure {
    /// Creates a stable lower-snake-case failure class.
    ///
    /// # Errors
    ///
    /// Rejects empty, oversized, or non-lower-snake-case classes.
    pub fn new(class: &'static str) -> Result<Self, InvalidFailureClass> {
        if class.is_empty()
            || class.len() > 64
            || !class
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        {
            return Err(InvalidFailureClass);
        }
        Ok(Self { class })
    }

    /// Returns the stable privacy-safe class.
    #[must_use]
    pub const fn class(self) -> &'static str {
        self.class
    }
}

/// Failure-class validation error.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[error("driver task failure class is invalid")]
pub struct InvalidFailureClass;

/// Admission failure after drain or at the configured task bound.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum TaskAdmissionError {
    /// Shutdown has started and no new work may be admitted.
    #[error("driver task supervisor is draining")]
    Draining,
    /// The configured in-flight bound has been reached.
    #[error("driver task supervisor is at capacity")]
    AtCapacity,
}

/// Aggregate outcome after every owned task has terminated.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[error("driver task drain reported {failed} failures and {panicked} panics")]
pub struct TaskDrainError {
    /// Tasks returning a classified failure.
    pub failed: u64,
    /// Tasks that panicked or were cancelled unexpectedly.
    pub panicked: u64,
}

/// Privacy-safe supervisor counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SupervisorSnapshot {
    /// Whether new tasks are accepted.
    pub accepting: bool,
    /// Tasks currently owned by the supervisor.
    pub active: usize,
    /// Tasks completing successfully.
    pub completed: u64,
    /// Tasks returning classified failures.
    pub failed: u64,
    /// Tasks panicking or being unexpectedly cancelled.
    pub panicked: u64,
}

struct Shared {
    state: AtomicU8,
    capacity: usize,
    active: AtomicUsize,
    completed: AtomicU64,
    failed: AtomicU64,
    panicked: AtomicU64,
    tasks: Mutex<JoinSet<()>>,
}

/// Cloneable admission and lifecycle handle owning every spawned driver task.
#[derive(Clone)]
pub struct DriverTaskSupervisor {
    shared: Arc<Shared>,
}

impl DriverTaskSupervisor {
    /// Creates a bounded supervisor.
    ///
    /// # Errors
    ///
    /// Rejects zero or implausibly large capacity.
    pub fn new(capacity: usize) -> Result<Self, TaskAdmissionError> {
        if capacity == 0 || capacity > 4096 {
            return Err(TaskAdmissionError::AtCapacity);
        }
        Ok(Self {
            shared: Arc::new(Shared {
                state: AtomicU8::new(ACCEPTING),
                capacity,
                active: AtomicUsize::new(0),
                completed: AtomicU64::new(0),
                failed: AtomicU64::new(0),
                panicked: AtomicU64::new(0),
                tasks: Mutex::new(JoinSet::new()),
            }),
        })
    }

    /// Admits a task while the supervisor is accepting and below capacity.
    ///
    /// # Errors
    ///
    /// Returns [`TaskAdmissionError::Draining`] after shutdown starts or
    /// [`TaskAdmissionError::AtCapacity`] at the configured bound.
    pub async fn spawn<F>(&self, _kind: DriverTaskKind, task: F) -> Result<(), TaskAdmissionError>
    where
        F: Future<Output = Result<(), DriverTaskFailure>> + Send + 'static,
    {
        let mut tasks = self.shared.tasks.lock().await;
        while let Some(outcome) = tasks.try_join_next() {
            if outcome.is_err() {
                self.shared.active.fetch_sub(1, Ordering::SeqCst);
                self.shared.panicked.fetch_add(1, Ordering::SeqCst);
            }
        }
        if self.shared.state.load(Ordering::SeqCst) != ACCEPTING {
            return Err(TaskAdmissionError::Draining);
        }
        self.shared
            .active
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |active| {
                (active < self.shared.capacity).then_some(active + 1)
            })
            .map_err(|_| TaskAdmissionError::AtCapacity)?;
        if self.shared.state.load(Ordering::SeqCst) != ACCEPTING {
            self.shared.active.fetch_sub(1, Ordering::SeqCst);
            return Err(TaskAdmissionError::Draining);
        }
        let shared = Arc::clone(&self.shared);
        tasks.spawn(async move {
            match task.await {
                Ok(()) => {
                    shared.completed.fetch_add(1, Ordering::SeqCst);
                }
                Err(_) => {
                    shared.failed.fetch_add(1, Ordering::SeqCst);
                }
            }
            shared.active.fetch_sub(1, Ordering::SeqCst);
        });
        Ok(())
    }

    /// Atomically prevents any later admission.
    pub fn begin_draining(&self) {
        let _ = self.shared.state.compare_exchange(
            ACCEPTING,
            DRAINING,
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
    }

    /// Waits for all admitted tasks and reports aggregate failure counts.
    ///
    /// # Errors
    ///
    /// Returns aggregate counts after every task is reaped when any task failed,
    /// panicked, or was unexpectedly cancelled.
    pub async fn drain(&self) -> Result<(), TaskDrainError> {
        self.begin_draining();
        let mut tasks = self.shared.tasks.lock().await;
        while let Some(outcome) = tasks.join_next().await {
            if outcome.is_err() {
                self.shared.active.fetch_sub(1, Ordering::SeqCst);
                self.shared.panicked.fetch_add(1, Ordering::SeqCst);
            }
        }
        self.shared.state.store(STOPPED, Ordering::SeqCst);
        let snapshot = self.snapshot();
        if snapshot.failed == 0 && snapshot.panicked == 0 {
            Ok(())
        } else {
            Err(TaskDrainError {
                failed: snapshot.failed,
                panicked: snapshot.panicked,
            })
        }
    }

    /// Returns bounded counters without task payloads or subject identifiers.
    #[must_use]
    pub fn snapshot(&self) -> SupervisorSnapshot {
        SupervisorSnapshot {
            accepting: self.shared.state.load(Ordering::SeqCst) == ACCEPTING,
            active: self.shared.active.load(Ordering::SeqCst),
            completed: self.shared.completed.load(Ordering::SeqCst),
            failed: self.shared.failed.load(Ordering::SeqCst),
            panicked: self.shared.panicked.load(Ordering::SeqCst),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn drain_reaps_all_tasks_and_closes_admission() {
        let supervisor = DriverTaskSupervisor::new(2).unwrap();
        supervisor
            .spawn(DriverTaskKind::RouteSet, async { Ok(()) })
            .await
            .unwrap();
        supervisor
            .spawn(DriverTaskKind::Release, async { Ok(()) })
            .await
            .unwrap();
        supervisor.drain().await.unwrap();
        assert_eq!(
            supervisor.snapshot(),
            SupervisorSnapshot {
                accepting: false,
                active: 0,
                completed: 2,
                failed: 0,
                panicked: 0
            }
        );
        assert_eq!(
            supervisor
                .spawn(DriverTaskKind::Retention, async { Ok(()) })
                .await,
            Err(TaskAdmissionError::Draining)
        );
    }

    #[tokio::test]
    async fn drain_reports_classified_failure_after_reaping_every_task() {
        let supervisor = DriverTaskSupervisor::new(2).unwrap();
        supervisor
            .spawn(DriverTaskKind::Release, async {
                Err(DriverTaskFailure::new("dispatch_failed").unwrap())
            })
            .await
            .unwrap();
        supervisor
            .spawn(DriverTaskKind::SafetyCleanup, async { Ok(()) })
            .await
            .unwrap();
        assert_eq!(
            supervisor.drain().await,
            Err(TaskDrainError {
                failed: 1,
                panicked: 0
            })
        );
        assert_eq!(supervisor.snapshot().completed, 1);
    }

    #[tokio::test]
    async fn completed_task_releases_capacity_before_shutdown() {
        let supervisor = DriverTaskSupervisor::new(1).unwrap();
        supervisor
            .spawn(DriverTaskKind::RouteSet, async { Ok(()) })
            .await
            .unwrap();
        while supervisor.snapshot().active != 0 {
            tokio::task::yield_now().await;
        }
        supervisor
            .spawn(DriverTaskKind::Release, async { Ok(()) })
            .await
            .unwrap();
        supervisor.drain().await.unwrap();
        assert_eq!(supervisor.snapshot().completed, 2);
    }
}
