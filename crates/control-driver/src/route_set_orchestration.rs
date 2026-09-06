//! Active orchestration for immutable full-fleet route-set publication.

use async_trait::async_trait;

use std::future::Future;

use crate::startup_orchestration::{
    PublishedStartup, SealedStartupFailure, StartupFailure, StartupPhase, StartupPublicationPort,
    publish_sealed_startup,
};

/// Prior selector evidence captured before route-set staging begins.
#[derive(Debug, PartialEq, Eq)]
pub struct PriorRouteSet<P> {
    evidence: P,
}

impl<P> PriorRouteSet<P> {
    /// Borrows the authenticated prior selector evidence.
    #[must_use]
    pub const fn evidence(&self) -> &P {
        &self.evidence
    }
}

/// Complete result of an active full-route-set publication.
#[derive(Debug, PartialEq, Eq)]
pub struct PublishedRouteSet<P, S> {
    prior: PriorRouteSet<P>,
    startup: PublishedStartup<S>,
}

/// Active full-fleet route set published from an already sealed generation.
#[derive(Debug, PartialEq, Eq)]
pub struct PublishedSealedRouteSet<P, S> {
    prior: PriorRouteSet<P>,
    published: S,
}

impl<P, S> PublishedSealedRouteSet<P, S> {
    /// Borrows the authenticated prior selector bound to publication.
    #[must_use]
    pub const fn prior(&self) -> &PriorRouteSet<P> {
        &self.prior
    }

    /// Consumes the result and returns the published generation handle.
    #[must_use]
    pub fn into_published(self) -> S {
        self.published
    }
}

/// Post-seal route-set failure retaining its authenticated prior selector.
#[derive(Debug, PartialEq, Eq)]
pub struct SealedRouteSetFailure<P, S, R, E> {
    prior: PriorRouteSet<P>,
    source: SealedStartupFailure<S, R, E>,
}

impl<P, S, R, E> SealedRouteSetFailure<P, S, R, E> {
    /// Borrows the prior selector that remains bound to recovery.
    #[must_use]
    pub const fn prior(&self) -> &PriorRouteSet<P> {
        &self.prior
    }

    /// Borrows the bounded adapter failure while retaining exact recovery ownership.
    #[must_use]
    pub const fn source(&self) -> &E {
        self.source.source()
    }

    /// Consumes recovery evidence and returns the bounded adapter failure.
    #[must_use]
    pub fn into_source(self) -> E {
        self.source.into_source()
    }
}

/// Publishes an already sealed full-fleet generation bound to exact prior
/// selector evidence.
///
/// # Errors
///
/// Returns the prior evidence together with forward-only generation recovery
/// ownership for every post-seal failure.
pub async fn publish_sealed_route_set<
    Prior,
    Sealed,
    Published,
    Recovery,
    Error,
    Seal,
    SealFuture,
    Start,
    StartFuture,
    Publish,
>(
    prior: Prior,
    sealed: Sealed,
    seal_database: Seal,
    start_database_publication: Start,
    publish_local: Publish,
) -> Result<
    PublishedSealedRouteSet<Prior, Published>,
    SealedRouteSetFailure<Prior, Sealed, Recovery, Error>,
>
where
    Seal: FnOnce() -> SealFuture,
    SealFuture: Future<Output = Result<(), Error>>,
    Start: FnOnce() -> StartFuture,
    StartFuture: Future<Output = Result<(), Error>>,
    Publish: FnOnce(Sealed, &Prior) -> Result<Published, (Recovery, Error)>,
{
    let prior = PriorRouteSet { evidence: prior };
    match publish_sealed_startup(
        sealed,
        seal_database,
        start_database_publication,
        |sealed| publish_local(sealed, prior.evidence()),
    )
    .await
    {
        Ok(published) => Ok(PublishedSealedRouteSet { prior, published }),
        Err(source) => Err(SealedRouteSetFailure { prior, source }),
    }
}

impl<P, S> PublishedRouteSet<P, S> {
    /// Borrows the prior selector evidence bound to this publication.
    #[must_use]
    pub const fn prior(&self) -> &PriorRouteSet<P> {
        &self.prior
    }

    /// Borrows the published immutable generation evidence.
    #[must_use]
    pub const fn published(&self) -> &PublishedStartup<S> {
        &self.startup
    }
}

/// Failure while observing the prior selector or publishing the new generation.
#[derive(Debug, PartialEq, Eq)]
pub enum RouteSetFailure<P, S, E> {
    /// No local generation was created because prior observation failed.
    Prior(E),
    /// Publication failed after prior evidence was authenticated.
    Publication {
        /// Authenticated prior evidence that remains bound to recovery.
        prior: PriorRouteSet<P>,
        /// Startup protocol failure, including recovery ownership after seal.
        source: StartupFailure<S, E>,
    },
}

/// Effects required by active full-route-set publication.
#[async_trait]
pub trait RouteSetPublicationPort: StartupPublicationPort {
    /// Authenticated prior selector representation.
    type Prior: Send;

    /// Observe and authenticate the prior selector before any staging effect.
    async fn observe_prior(&mut self) -> Result<Self::Prior, Self::Error>;
    /// Bind staged membership to the exact prior selector evidence.
    async fn bind_prior(
        &mut self,
        prior: &Self::Prior,
        sealed: &Self::Sealed,
    ) -> Result<(), Self::Error>;
}

/// Publishes a full route set through the active supervised entrypoint.
///
/// # Errors
///
/// Returns [`RouteSetFailure::Prior`] before staging, or a publication failure
/// retaining both prior evidence and any required sealed-generation ownership.
pub async fn publish_route_set<P>(
    port: &mut P,
) -> Result<PublishedRouteSet<P::Prior, P::Sealed>, RouteSetFailure<P::Prior, P::Sealed, P::Error>>
where
    P: RouteSetPublicationPort + Send,
{
    let prior = PriorRouteSet {
        evidence: port.observe_prior().await.map_err(RouteSetFailure::Prior)?,
    };
    let sealed = match port.seal_local().await {
        Ok(sealed) => sealed,
        Err(source) => {
            return Err(RouteSetFailure::Publication {
                prior,
                source: StartupFailure::Reversible(source),
            });
        }
    };
    if let Err(source) = port.bind_prior(prior.evidence(), &sealed).await {
        return Err(RouteSetFailure::Publication {
            prior,
            source: StartupFailure::RecoveryRequired {
                phase: StartupPhase::LocalSeal,
                ownership: sealed,
                source,
            },
        });
    }
    if let Err(source) = port.seal_database(&sealed).await {
        return Err(recovery_failure(
            prior,
            sealed,
            StartupPhase::DatabaseSeal,
            source,
        ));
    }
    if let Err(source) = port.start_database_publication(&sealed).await {
        return Err(recovery_failure(
            prior,
            sealed,
            StartupPhase::DatabasePublicationStart,
            source,
        ));
    }
    if let Err(source) = port.create_local_marker(&sealed).await {
        return Err(recovery_failure(
            prior,
            sealed,
            StartupPhase::LocalPublicationMarker,
            source,
        ));
    }
    if let Err(source) = port.exchange_selector(&sealed).await {
        return Err(recovery_failure(
            prior,
            sealed,
            StartupPhase::SelectorExchange,
            source,
        ));
    }
    let startup = PublishedStartup::from_sealed(sealed);
    Ok(PublishedRouteSet { prior, startup })
}

fn recovery_failure<P, S, E>(
    prior: PriorRouteSet<P>,
    sealed: S,
    phase: StartupPhase,
    source: E,
) -> RouteSetFailure<P, S, E> {
    RouteSetFailure::Publication {
        prior,
        source: StartupFailure::RecoveryRequired {
            phase,
            ownership: sealed,
            source,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Port(Vec<&'static str>);

    #[async_trait]
    impl StartupPublicationPort for Port {
        type Sealed = u8;
        type Error = &'static str;
        async fn seal_local(&mut self) -> Result<u8, Self::Error> {
            self.0.push("seal");
            Ok(3)
        }
        async fn seal_database(&mut self, _: &u8) -> Result<(), Self::Error> {
            self.0.push("db-seal");
            Ok(())
        }
        async fn start_database_publication(&mut self, _: &u8) -> Result<(), Self::Error> {
            self.0.push("start");
            Ok(())
        }
        async fn create_local_marker(&mut self, _: &u8) -> Result<(), Self::Error> {
            self.0.push("marker");
            Ok(())
        }
        async fn exchange_selector(&mut self, _: &u8) -> Result<(), Self::Error> {
            self.0.push("exchange");
            Ok(())
        }
    }

    #[async_trait]
    impl RouteSetPublicationPort for Port {
        type Prior = &'static str;
        async fn observe_prior(&mut self) -> Result<Self::Prior, Self::Error> {
            self.0.push("prior");
            Ok("boot-live")
        }
        async fn bind_prior(
            &mut self,
            _: &Self::Prior,
            _: &Self::Sealed,
        ) -> Result<(), Self::Error> {
            self.0.push("bind");
            Ok(())
        }
    }

    #[tokio::test]
    async fn active_entrypoint_binds_prior_to_published_generation() {
        let mut port = Port(Vec::new());
        let result = publish_route_set(&mut port).await.unwrap();
        assert_eq!(result.prior().evidence(), &"boot-live");
        assert_eq!(result.published().sealed(), &3);
        assert_eq!(
            port.0,
            [
                "prior", "seal", "bind", "db-seal", "start", "marker", "exchange"
            ]
        );
    }

    #[tokio::test]
    async fn active_post_seal_entrypoint_passes_exact_prior_and_retains_it_on_failure() {
        let prior = String::from("generations/boot-live@7:11");
        let published = publish_sealed_route_set(
            prior.clone(),
            4_u8,
            || async { Ok::<_, &'static str>(()) },
            || async { Ok::<_, &'static str>(()) },
            |sealed, observed_prior| {
                assert_eq!(observed_prior, &prior);
                Ok::<_, (u16, &'static str)>(u16::from(sealed))
            },
        )
        .await
        .unwrap();
        assert_eq!(published.prior().evidence(), &prior);
        assert_eq!(published.into_published(), 4_u16);

        let failure = publish_sealed_route_set(
            prior.clone(),
            5_u8,
            || async { Ok::<_, &'static str>(()) },
            || async { Err::<(), _>("start_unknown") },
            |_, _| Ok::<_, (u16, &'static str)>(0_u16),
        )
        .await
        .unwrap_err();
        assert_eq!(failure.prior().evidence(), &prior);
        assert_eq!(failure.into_source(), "start_unknown");
    }
}
