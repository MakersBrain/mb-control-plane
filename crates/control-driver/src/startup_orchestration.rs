//! Ordered startup publication across filesystem and durable boundaries.

use std::future::Future;

use async_trait::async_trait;

/// Durable or local phase at which startup publication stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartupPhase {
    /// Local immutable generation has been sealed.
    LocalSeal,
    /// The database seal transition was attempted.
    DatabaseSeal,
    /// The database publication-start transition was attempted.
    DatabasePublicationStart,
    /// The local publication marker was attempted.
    LocalPublicationMarker,
    /// The selector exchange was attempted.
    SelectorExchange,
}

/// Exclusive sealed-generation ownership while the database-seal write is
/// commit-ambiguous.
///
/// The inner generation is deliberately inaccessible until the caller has
/// confirmed the durable transition. This prevents an error path from
/// recovering an unpublished cleanup capability while the write may have
/// committed.
pub struct DatabaseSealPending<S>(S);

impl<S> DatabaseSealPending<S> {
    /// Moves sealed-generation ownership into the ambiguous transition.
    #[must_use]
    pub const fn new(sealed: S) -> Self {
        Self(sealed)
    }

    /// Returns sealed-generation ownership after durable confirmation.
    #[must_use]
    pub fn confirmed(self) -> S {
        self.0
    }

    /// Returns ownership for forward-only recovery after an ambiguous failure.
    #[must_use]
    pub fn recovery_required(self) -> S {
        self.0
    }
}

/// Exclusive sealed-generation ownership while publication-start is
/// commit-ambiguous.
pub struct DatabasePublicationStartPending<S>(S);

impl<S> DatabasePublicationStartPending<S> {
    /// Moves database-sealed generation ownership into the transition.
    #[must_use]
    pub const fn new(sealed: S) -> Self {
        Self(sealed)
    }

    /// Returns sealed-generation ownership after durable confirmation.
    #[must_use]
    pub fn confirmed(self) -> S {
        self.0
    }

    /// Returns ownership for forward-only recovery after an ambiguous failure.
    #[must_use]
    pub fn recovery_required(self) -> S {
        self.0
    }
}

/// Failure after local sealing, retaining the exact recovery-owned evidence.
#[derive(Debug, PartialEq, Eq)]
pub enum SealedStartupFailure<S, R, E> {
    /// The database-seal mutation failed or became commit-ambiguous.
    DatabaseSeal {
        /// Exact sealed generation that may have crossed the boundary.
        ownership: S,
        /// Bounded adapter failure.
        source: E,
    },
    /// The database publication-start mutation failed or became ambiguous.
    DatabasePublicationStart {
        /// Exact database-sealed generation.
        ownership: S,
        /// Bounded adapter failure.
        source: E,
    },
    /// Marker creation or selector exchange failed after durable publication start.
    LocalPublication {
        /// Filesystem-specific forward recovery evidence.
        ownership: R,
        /// Bounded adapter failure.
        source: E,
    },
}

impl<S, R, E> SealedStartupFailure<S, R, E> {
    /// Borrows the bounded adapter failure without discarding recovery ownership.
    #[must_use]
    pub const fn source(&self) -> &E {
        match self {
            Self::DatabaseSeal { source, .. }
            | Self::DatabasePublicationStart { source, .. }
            | Self::LocalPublication { source, .. } => source,
        }
    }

    /// Consumes recovery evidence and returns the bounded adapter failure.
    #[must_use]
    pub fn into_source(self) -> E {
        match self {
            Self::DatabaseSeal { source, .. }
            | Self::DatabasePublicationStart { source, .. }
            | Self::LocalPublication { source, .. } => source,
        }
    }
}

/// Runs the production forward-only protocol after local filesystem sealing.
///
/// The compatibility driver calls this boundary for database seal, database
/// publication start, and marker/selector publication. Both database writes
/// move the sealed handle before their futures are polled.
///
/// # Errors
///
/// Every error retains exact recovery ownership. No post-seal failure can
/// return an unpublished cleanup handle.
pub async fn publish_sealed_startup<S, P, R, E, Seal, SealFuture, Start, StartFuture, Publish>(
    sealed: S,
    seal_database: Seal,
    start_database_publication: Start,
    publish_local: Publish,
) -> Result<P, SealedStartupFailure<S, R, E>>
where
    Seal: FnOnce() -> SealFuture,
    SealFuture: Future<Output = Result<(), E>>,
    Start: FnOnce() -> StartFuture,
    StartFuture: Future<Output = Result<(), E>>,
    Publish: FnOnce(S) -> Result<P, (R, E)>,
{
    let seal_pending = DatabaseSealPending::new(sealed);
    if let Err(source) = seal_database().await {
        return Err(SealedStartupFailure::DatabaseSeal {
            ownership: seal_pending.recovery_required(),
            source,
        });
    }
    let start_pending = DatabasePublicationStartPending::new(seal_pending.confirmed());
    if let Err(source) = start_database_publication().await {
        return Err(SealedStartupFailure::DatabasePublicationStart {
            ownership: start_pending.recovery_required(),
            source,
        });
    }
    publish_local(start_pending.confirmed())
        .map_err(|(ownership, source)| SealedStartupFailure::LocalPublication { ownership, source })
}

/// Failure before or after the startup generation becomes recovery-owned.
#[derive(Debug, PartialEq, Eq)]
pub enum StartupFailure<S, E> {
    /// Sealing failed, so no immutable generation exists to recover.
    Reversible(E),
    /// A sealed generation must be reconciled; it is never returned as disposable.
    RecoveryRequired {
        /// Last linearization point attempted.
        phase: StartupPhase,
        /// Exclusive ownership of the sealed generation evidence.
        ownership: S,
        /// Bounded capability failure.
        source: E,
    },
}

/// Evidence returned after all five startup linearization points succeed.
#[derive(Debug, PartialEq, Eq)]
pub struct PublishedStartup<S> {
    sealed: S,
}

impl<S> PublishedStartup<S> {
    pub(crate) const fn from_sealed(sealed: S) -> Self {
        Self { sealed }
    }

    /// Borrows the sealed evidence that was durably published and selected.
    #[must_use]
    pub const fn sealed(&self) -> &S {
        &self.sealed
    }
}

/// Narrow effects needed to publish one startup generation.
#[async_trait]
pub trait StartupPublicationPort {
    /// Immutable generation evidence owned throughout the protocol.
    type Sealed: Send;
    /// Concrete bounded failure.
    type Error: Send;

    /// Seal local files and membership before any durable publication transition.
    async fn seal_local(&mut self) -> Result<Self::Sealed, Self::Error>;
    /// Record the exact sealed digest and membership in the database.
    async fn seal_database(&mut self, sealed: &Self::Sealed) -> Result<(), Self::Error>;
    /// Durably record that forward-only publication is starting.
    async fn start_database_publication(
        &mut self,
        sealed: &Self::Sealed,
    ) -> Result<(), Self::Error>;
    /// Create and synchronize the local marker for the sealed generation.
    async fn create_local_marker(&mut self, sealed: &Self::Sealed) -> Result<(), Self::Error>;
    /// Atomically select the exact marked generation.
    async fn exchange_selector(&mut self, sealed: &Self::Sealed) -> Result<(), Self::Error>;
}

/// Runs startup publication in its durable order.
///
/// Once local sealing succeeds, every error returns [`StartupFailure::RecoveryRequired`]
/// with the sealed evidence. Callers therefore cannot regain a pre-seal cleanup handle.
///
/// # Errors
///
/// Returns a reversible failure only for local seal failure. Every later failure
/// includes exclusive recovery ownership and the attempted phase.
pub async fn publish_startup<P>(
    port: &mut P,
) -> Result<PublishedStartup<P::Sealed>, StartupFailure<P::Sealed, P::Error>>
where
    P: StartupPublicationPort + Send,
{
    let sealed = port
        .seal_local()
        .await
        .map_err(StartupFailure::Reversible)?;
    if let Err(source) = port.seal_database(&sealed).await {
        return Err(StartupFailure::RecoveryRequired {
            phase: StartupPhase::DatabaseSeal,
            ownership: sealed,
            source,
        });
    }
    if let Err(source) = port.start_database_publication(&sealed).await {
        return Err(StartupFailure::RecoveryRequired {
            phase: StartupPhase::DatabasePublicationStart,
            ownership: sealed,
            source,
        });
    }
    if let Err(source) = port.create_local_marker(&sealed).await {
        return Err(StartupFailure::RecoveryRequired {
            phase: StartupPhase::LocalPublicationMarker,
            ownership: sealed,
            source,
        });
    }
    if let Err(source) = port.exchange_selector(&sealed).await {
        return Err(StartupFailure::RecoveryRequired {
            phase: StartupPhase::SelectorExchange,
            ownership: sealed,
            source,
        });
    }
    Ok(PublishedStartup::from_sealed(sealed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Sealed(u8);

    struct RecordingPort {
        fail_at: Option<&'static str>,
        effects: Vec<&'static str>,
    }

    impl RecordingPort {
        fn step(&mut self, name: &'static str) -> Result<(), &'static str> {
            self.effects.push(name);
            (self.fail_at != Some(name)).then_some(()).ok_or(name)
        }
    }

    #[async_trait]
    impl StartupPublicationPort for RecordingPort {
        type Sealed = Sealed;
        type Error = &'static str;

        async fn seal_local(&mut self) -> Result<Self::Sealed, Self::Error> {
            self.step("local_seal")?;
            Ok(Sealed(7))
        }

        async fn seal_database(&mut self, _: &Self::Sealed) -> Result<(), Self::Error> {
            self.step("database_seal")
        }

        async fn start_database_publication(
            &mut self,
            _: &Self::Sealed,
        ) -> Result<(), Self::Error> {
            self.step("database_start")
        }

        async fn create_local_marker(&mut self, _: &Self::Sealed) -> Result<(), Self::Error> {
            self.step("marker")
        }

        async fn exchange_selector(&mut self, _: &Self::Sealed) -> Result<(), Self::Error> {
            self.step("selector")
        }
    }

    #[tokio::test]
    async fn startup_orders_all_linearization_points() {
        let mut port = RecordingPort {
            fail_at: None,
            effects: Vec::new(),
        };
        let published = publish_startup(&mut port).await.unwrap();
        assert_eq!(published.sealed(), &Sealed(7));
        assert_eq!(
            port.effects,
            [
                "local_seal",
                "database_seal",
                "database_start",
                "marker",
                "selector"
            ]
        );
    }

    #[tokio::test]
    async fn every_post_seal_failure_returns_recovery_ownership_and_stops_effects() {
        let cases = [
            ("database_seal", StartupPhase::DatabaseSeal, 2),
            ("database_start", StartupPhase::DatabasePublicationStart, 3),
            ("marker", StartupPhase::LocalPublicationMarker, 4),
            ("selector", StartupPhase::SelectorExchange, 5),
        ];
        for (failure, expected_phase, expected_effects) in cases {
            let mut port = RecordingPort {
                fail_at: Some(failure),
                effects: Vec::new(),
            };
            let error = publish_startup(&mut port).await.unwrap_err();
            assert_eq!(port.effects.len(), expected_effects);
            assert_eq!(
                error,
                StartupFailure::RecoveryRequired {
                    phase: expected_phase,
                    ownership: Sealed(7),
                    source: failure,
                }
            );
        }
    }

    #[tokio::test]
    async fn local_seal_failure_is_the_only_reversible_failure() {
        let mut port = RecordingPort {
            fail_at: Some("local_seal"),
            effects: Vec::new(),
        };
        assert_eq!(
            publish_startup(&mut port).await,
            Err(StartupFailure::Reversible("local_seal"))
        );
        assert_eq!(port.effects, ["local_seal"]);
    }

    #[test]
    fn ambiguous_database_transitions_move_and_restore_exclusive_ownership() {
        let sealed = Sealed(9);
        let after_seal = DatabaseSealPending::new(sealed).confirmed();
        let after_start = DatabasePublicationStartPending::new(after_seal).confirmed();
        assert_eq!(after_start, Sealed(9));
    }

    #[tokio::test]
    async fn production_post_seal_protocol_orders_effects_and_retains_recovery_evidence() {
        use std::cell::RefCell;

        let effects = RefCell::new(Vec::new());
        let published = publish_sealed_startup(
            7_u8,
            || async {
                effects.borrow_mut().push("database_seal");
                Ok::<_, &'static str>(())
            },
            || async {
                effects.borrow_mut().push("database_start");
                Ok::<_, &'static str>(())
            },
            |sealed| {
                effects.borrow_mut().push("marker_and_selector");
                Ok::<_, (u16, &'static str)>(u16::from(sealed))
            },
        )
        .await
        .unwrap();
        assert_eq!(published, 7_u16);
        assert_eq!(
            effects.into_inner(),
            ["database_seal", "database_start", "marker_and_selector"]
        );

        let failure = publish_sealed_startup(
            9_u8,
            || async { Ok::<_, &'static str>(()) },
            || async { Err::<(), _>("start_unknown") },
            |_| Ok::<_, (u16, &'static str)>(0_u16),
        )
        .await
        .unwrap_err();
        assert_eq!(
            failure,
            SealedStartupFailure::DatabasePublicationStart {
                ownership: 9,
                source: "start_unknown"
            }
        );

        let failure = publish_sealed_startup(
            11_u8,
            || async { Ok::<_, &'static str>(()) },
            || async { Ok::<_, &'static str>(()) },
            |_| Err::<u16, _>((13_u16, "selector_unknown")),
        )
        .await
        .unwrap_err();
        assert_eq!(
            failure,
            SealedStartupFailure::LocalPublication {
                ownership: 13,
                source: "selector_unknown"
            }
        );
    }
}
