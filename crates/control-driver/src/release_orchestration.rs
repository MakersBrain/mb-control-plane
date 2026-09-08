//! Verified fleet release adoption and forward publication.

use async_trait::async_trait;
use thiserror::Error;
use uuid::Uuid;

/// Release target class with the distinct initial empty-fleet precondition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseTarget {
    /// First release into an empty fleet.
    Initial,
    /// Forward replacement of an existing fleet release.
    Fleet,
}

/// Closed failure for release-target snapshot validation.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum ReleaseTargetError {
    /// Initial release was requested for a non-empty fleet.
    #[error("initial release requires an empty fleet")]
    FleetNotEmpty,
}

/// Validates the release target against authenticated fleet membership.
///
/// # Errors
///
/// Rejects an initial release whenever the verified fleet snapshot is not
/// empty. Fleet releases have no empty-snapshot precondition.
pub fn validate_target_snapshot(
    target: ReleaseTarget,
    snapshot_is_empty: bool,
) -> Result<(), ReleaseTargetError> {
    if target == ReleaseTarget::Initial && !snapshot_is_empty {
        Err(ReleaseTargetError::FleetNotEmpty)
    } else {
        Ok(())
    }
}

/// Closed validation failure for deployment-platform release selection.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum ReleasePlatformError {
    /// No Linux descriptor matches the architecture of this driver host.
    #[error("release has no descriptor for the deployment host platform")]
    RuntimePlatformMissing,
    /// The release does not contain the matching extension descriptor.
    #[error("extension platform descriptor is absent")]
    ExtensionPlatformMissing,
    /// The release does not contain a qualification for the selected pair.
    #[error("pair qualification is absent")]
    PairQualificationMissing,
}

/// Selects the complete, mutually-qualified release descriptor for this host.
///
/// Keeping host architecture selection beside release orchestration makes the
/// driver package the owner of the release contract. Callers receive borrowed
/// manifest data and cannot accidentally combine descriptors from different
/// platforms.
pub fn selected_release_platform(
    manifest: &control_domain::release::ApplicationReleaseManifest,
) -> Result<
    (
        &control_domain::release::OdooRuntimePlatform,
        &control_domain::release::ExtensionPlatform,
        &control_domain::release::PairQualification,
    ),
    ReleasePlatformError,
> {
    let architecture = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        architecture => architecture,
    };
    let runtime = manifest
        .odoo_runtime
        .platforms
        .iter()
        .find(|value| value.platform.os == "linux" && value.platform.architecture == architecture)
        .ok_or(ReleasePlatformError::RuntimePlatformMissing)?;
    let extension = manifest
        .extension_bundle
        .platforms
        .iter()
        .find(|value| value.platform == runtime.platform)
        .ok_or(ReleasePlatformError::ExtensionPlatformMissing)?;
    let pair = manifest
        .pair_qualifications
        .iter()
        .find(|value| value.platform == runtime.platform)
        .ok_or(ReleasePlatformError::PairQualificationMissing)?;
    Ok((runtime, extension, pair))
}

/// One tenant route replacement prepared for an immutable release exchange.
#[derive(Debug, PartialEq, Eq)]
pub struct ReleaseRouteCandidate {
    workshop_id: Uuid,
    previous: Vec<u8>,
    candidate: Vec<u8>,
}

impl ReleaseRouteCandidate {
    /// Creates a route replacement bound to the tenant's prior route bytes.
    #[must_use]
    pub fn new(workshop_id: Uuid, previous: Vec<u8>, candidate: Vec<u8>) -> Self {
        Self {
            workshop_id,
            previous,
            candidate,
        }
    }

    /// Returns the tenant whose route is being replaced.
    #[must_use]
    pub const fn workshop_id(&self) -> Uuid {
        self.workshop_id
    }

    /// Returns the authenticated prior route bytes used for recovery.
    #[must_use]
    pub fn previous(&self) -> &[u8] {
        &self.previous
    }

    /// Returns the candidate route bytes to publish.
    #[must_use]
    pub fn candidate(&self) -> &[u8] {
        &self.candidate
    }
}

/// Effects needed to exchange an already-authenticated release route set.
#[async_trait]
pub trait ReleaseRoutePublicationPort {
    /// Bounded effect failure.
    type Error: Send;

    /// Atomically replace one tenant route file.
    async fn write_route(&mut self, workshop_id: Uuid, candidate: &[u8])
    -> Result<(), Self::Error>;
    /// Atomically publish the release gateway generation identity.
    async fn write_generation(&mut self, generation: &[u8]) -> Result<(), Self::Error>;
    /// Reload the gateway after all candidate files are installed.
    async fn reload(&mut self, digest: &str) -> Result<(), Self::Error>;
    /// Restore one route to its maintenance-safe prior bytes.
    async fn restore_route(
        &mut self,
        workshop_id: Uuid,
        previous: &[u8],
    ) -> Result<(), Self::Error>;
    /// Restore or remove the prior generation identity.
    async fn restore_generation(&mut self, previous: Option<&[u8]>) -> Result<(), Self::Error>;
}

/// Failure while exchanging a release route set.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ReleaseRoutePublicationError<E> {
    /// A forward effect failed before gateway reload.
    #[error("release route publication effect failed")]
    Effect(E),
    /// Gateway reload failed and recovery could not be confirmed.
    #[error("release gateway reload failed and route recovery could not be confirmed")]
    Recovery {
        /// Original gateway reload failure.
        reload: E,
        /// Recovery failure returned by the first failed restore effect.
        recovery: E,
    },
}

/// Exchanges a complete release route set and restores maintenance routes when
/// the gateway reload fails.
pub async fn publish_release_routes<P>(
    port: &mut P,
    candidates: &[ReleaseRouteCandidate],
    generation: &[u8],
    previous_generation: Option<&[u8]>,
    digest: &str,
) -> Result<(), ReleaseRoutePublicationError<P::Error>>
where
    P: ReleaseRoutePublicationPort + Send,
{
    for candidate in candidates {
        port.write_route(candidate.workshop_id(), candidate.candidate())
            .await
            .map_err(ReleaseRoutePublicationError::Effect)?;
    }
    port.write_generation(generation)
        .await
        .map_err(ReleaseRoutePublicationError::Effect)?;
    if let Err(reload) = port.reload(digest).await {
        for candidate in candidates {
            if let Err(recovery) = port
                .restore_route(candidate.workshop_id(), candidate.previous())
                .await
            {
                return Err(ReleaseRoutePublicationError::Recovery { reload, recovery });
            }
        }
        if let Err(recovery) = port.restore_generation(previous_generation).await {
            return Err(ReleaseRoutePublicationError::Recovery { reload, recovery });
        }
        return Err(ReleaseRoutePublicationError::Effect(reload));
    }
    Ok(())
}

/// Closed durable disposition for any failed or uncertain release dispatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmbiguousDispatchDisposition;

impl AmbiguousDispatchDisposition {
    /// Durable outcome that retains recovery ownership.
    #[must_use]
    pub const fn outcome(self) -> &'static str {
        "unknown"
    }

    /// Stable classifier that quarantines shared runtime authority.
    #[must_use]
    pub const fn safe_error(self) -> &'static str {
        "runtime_outcome_unknown"
    }
}

/// Returns the sole legal disposition after release dispatch returns an error.
#[must_use]
pub const fn ambiguous_dispatch_disposition() -> AmbiguousDispatchDisposition {
    AmbiguousDispatchDisposition
}

/// Closed production completion after shared-runtime release dispatch begins.
pub enum ReleaseDriverCompletion<'a> {
    /// Dispatch completed and its response is ready for durable receipt.
    Succeeded(&'a serde_json::Value),
    /// Dispatch returned an error, so shared authority must remain quarantined.
    DispatchUncertain,
}

/// Finalizes release dispatch using the only legal durable field combinations.
///
/// # Errors
///
/// Returns the persistence callback's failure.
pub fn finalize_release_dispatch(
    completion: ReleaseDriverCompletion<'_>,
) -> ReleaseDurableCompletion<'_> {
    match completion {
        ReleaseDriverCompletion::Succeeded(response) => ReleaseDurableCompletion {
            outcome: "succeeded",
            response: Some(response),
            safe_error: None,
        },
        ReleaseDriverCompletion::DispatchUncertain => ReleaseDurableCompletion {
            outcome: "unknown",
            response: None,
            safe_error: Some("runtime_outcome_unknown"),
        },
    }
}

/// Package-minted durable release completion fields.
pub struct ReleaseDurableCompletion<'a> {
    outcome: &'static str,
    response: Option<&'a serde_json::Value>,
    safe_error: Option<&'static str>,
}

impl<'a> ReleaseDurableCompletion<'a> {
    /// Exact durable outcome.
    #[must_use]
    pub const fn outcome(&self) -> &'static str {
        self.outcome
    }
    /// Exact successful response, when any.
    #[must_use]
    pub const fn response(&self) -> Option<&'a serde_json::Value> {
        self.response
    }
    /// Exact stable failure classifier, when any.
    #[must_use]
    pub const fn safe_error(&self) -> Option<&'static str> {
        self.safe_error
    }
}

/// ```compile_fail
/// use control_driver::release_orchestration::ReleaseDriverCompletion;
/// let _forbidden = ReleaseDriverCompletion::Failed;
/// ```
pub struct ReleaseDriverCompletionCannotRepresentClientFailure;

/// ```compile_fail
/// use control_driver::release_orchestration::ReleaseDurableCompletion;
/// let _forged = ReleaseDurableCompletion {
///     outcome: "failed", response: None, safe_error: Some("request_rejected")
/// };
/// ```
pub struct ReleaseDurableCompletionCannotBeForged;

/// Verified canonical fleet snapshot, constructible only after port verification.
pub struct VerifiedFleetSnapshot<S> {
    snapshot: S,
}

/// Exact durable receipt returned after release finalization.
#[derive(Debug, PartialEq, Eq)]
pub struct ReleaseReceipt<R> {
    evidence: R,
}

impl<R> ReleaseReceipt<R> {
    /// Borrows exact durable release receipt evidence.
    #[must_use]
    pub const fn evidence(&self) -> &R {
        &self.evidence
    }
}

/// Bounded release failure and quarantine outcome.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ReleaseError<E> {
    /// Fleet snapshot was not canonical or could not be verified.
    #[error("fleet snapshot verification failed")]
    Snapshot(E),
    /// Initial release found an existing fleet member.
    #[error("initial release requires an empty fleet")]
    FleetNotEmpty,
    /// Durable admission or generation preparation failed before dispatch.
    #[error("release preparation failed")]
    Preparation(E),
    /// Dispatch failed and shared authority was quarantined.
    #[error("release dispatch failed and authority was quarantined")]
    DispatchQuarantined(E),
    /// Dispatch and the mandatory quarantine transition both failed.
    #[error("release dispatch failed and quarantine could not be confirmed")]
    DispatchQuarantineFailed {
        /// Original bounded dispatch failure.
        dispatch: E,
        /// Bounded durable quarantine failure.
        quarantine: E,
    },
    /// Observation or durable receipt finalization failed after dispatch.
    #[error("release finalization failed")]
    Finalization(E),
}

/// Narrow release capability with verified snapshots and exact receipt evidence.
#[async_trait]
pub trait ReleasePort {
    /// Canonical fleet snapshot representation.
    type Snapshot: Send;
    /// Prepared immutable generation.
    type Generation: Send;
    /// Authenticated runtime observation.
    type Observation: Send;
    /// Exact receipt evidence persisted at completion.
    type Receipt: Send;
    /// Concrete bounded error.
    type Error: Send;

    /// Load and cryptographically verify the canonical fleet snapshot.
    async fn verify_snapshot(&mut self) -> Result<Self::Snapshot, Self::Error>;
    /// Return whether verified snapshot membership is empty.
    fn snapshot_is_empty(&self, snapshot: &Self::Snapshot) -> bool;
    /// Prepare and durably admit an immutable release generation.
    async fn prepare(
        &mut self,
        target: ReleaseTarget,
        snapshot: &VerifiedFleetSnapshot<Self::Snapshot>,
    ) -> Result<Self::Generation, Self::Error>;
    /// Dispatch the prepared release generation to the runtime.
    async fn dispatch(&mut self, generation: &Self::Generation) -> Result<(), Self::Error>;
    /// Quarantine shared release authority after an uncertain/failed dispatch.
    async fn quarantine(&mut self, generation: &Self::Generation) -> Result<(), Self::Error>;
    /// Observe and authenticate the running fleet identity after dispatch.
    async fn observe_runtime(
        &mut self,
        generation: &Self::Generation,
    ) -> Result<Self::Observation, Self::Error>;
    /// Persist the exact receipt atomically from authenticated runtime evidence.
    async fn finalize(
        &mut self,
        generation: &Self::Generation,
        observation: Self::Observation,
    ) -> Result<Self::Receipt, Self::Error>;
}

/// Adopts and publishes one release while preserving verification and quarantine order.
///
/// # Errors
///
/// Rejects a non-empty initial fleet before materialization. Any dispatch
/// failure is quarantined before it is returned.
pub async fn adopt_release<P: ReleasePort + Send>(
    port: &mut P,
    target: ReleaseTarget,
) -> Result<ReleaseReceipt<P::Receipt>, ReleaseError<P::Error>> {
    let snapshot = VerifiedFleetSnapshot {
        snapshot: port
            .verify_snapshot()
            .await
            .map_err(ReleaseError::Snapshot)?,
    };
    validate_target_snapshot(target, port.snapshot_is_empty(&snapshot.snapshot))
        .map_err(|ReleaseTargetError::FleetNotEmpty| ReleaseError::FleetNotEmpty)?;
    let generation = port
        .prepare(target, &snapshot)
        .await
        .map_err(ReleaseError::Preparation)?;
    if let Err(error) = port.dispatch(&generation).await {
        return match port.quarantine(&generation).await {
            Ok(()) => Err(ReleaseError::DispatchQuarantined(error)),
            Err(quarantine) => Err(ReleaseError::DispatchQuarantineFailed {
                dispatch: error,
                quarantine,
            }),
        };
    }
    let observation = port
        .observe_runtime(&generation)
        .await
        .map_err(ReleaseError::Finalization)?;
    let evidence = port
        .finalize(&generation, observation)
        .await
        .map_err(ReleaseError::Finalization)?;
    Ok(ReleaseReceipt { evidence })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Recording {
        fleet: usize,
        failures: &'static [&'static str],
        effects: Vec<&'static str>,
    }

    impl Recording {
        fn step(&mut self, name: &'static str) -> Result<(), &'static str> {
            self.effects.push(name);
            (!self.failures.contains(&name)).then_some(()).ok_or(name)
        }
    }

    #[async_trait]
    impl ReleasePort for Recording {
        type Snapshot = usize;
        type Generation = u8;
        type Observation = &'static str;
        type Receipt = &'static str;
        type Error = &'static str;
        async fn verify_snapshot(&mut self) -> Result<usize, Self::Error> {
            self.step("verify")?;
            Ok(self.fleet)
        }
        fn snapshot_is_empty(&self, snapshot: &usize) -> bool {
            *snapshot == 0
        }
        async fn prepare(
            &mut self,
            _: ReleaseTarget,
            _: &VerifiedFleetSnapshot<usize>,
        ) -> Result<u8, Self::Error> {
            self.step("prepare")?;
            Ok(1)
        }
        async fn dispatch(&mut self, _: &u8) -> Result<(), Self::Error> {
            self.step("dispatch")
        }
        async fn quarantine(&mut self, _: &u8) -> Result<(), Self::Error> {
            self.step("quarantine")
        }
        async fn observe_runtime(&mut self, _: &u8) -> Result<&'static str, Self::Error> {
            self.step("observe")?;
            Ok("running")
        }
        async fn finalize(
            &mut self,
            _: &u8,
            observation: &'static str,
        ) -> Result<&'static str, Self::Error> {
            self.step("finalize")?;
            assert_eq!(observation, "running");
            Ok("receipt")
        }
    }

    #[tokio::test]
    async fn initial_empty_fleet_check_precedes_materialization() {
        let mut port = Recording {
            fleet: 1,
            failures: &[],
            effects: Vec::new(),
        };
        assert_eq!(
            adopt_release(&mut port, ReleaseTarget::Initial).await,
            Err(ReleaseError::FleetNotEmpty)
        );
        assert_eq!(port.effects, ["verify"]);
    }

    #[test]
    fn target_snapshot_policy_is_closed() {
        assert_eq!(
            validate_target_snapshot(ReleaseTarget::Initial, false),
            Err(ReleaseTargetError::FleetNotEmpty)
        );
        assert!(validate_target_snapshot(ReleaseTarget::Initial, true).is_ok());
        assert!(validate_target_snapshot(ReleaseTarget::Fleet, false).is_ok());
    }

    #[tokio::test]
    async fn dispatch_failure_quarantines_before_return() {
        let mut port = Recording {
            fleet: 2,
            failures: &["dispatch"],
            effects: Vec::new(),
        };
        assert_eq!(
            adopt_release(&mut port, ReleaseTarget::Fleet).await,
            Err(ReleaseError::DispatchQuarantined("dispatch"))
        );
        assert_eq!(
            port.effects,
            ["verify", "prepare", "dispatch", "quarantine"]
        );
    }

    #[test]
    fn ambiguous_dispatch_policy_always_retains_quarantined_recovery() {
        let durable = finalize_release_dispatch(ReleaseDriverCompletion::DispatchUncertain);
        assert_eq!(durable.outcome(), "unknown");
        assert!(durable.response().is_none());
        assert_eq!(durable.safe_error(), Some("runtime_outcome_unknown"));
    }

    #[test]
    fn successful_dispatch_has_the_only_non_quarantined_completion() {
        let response = serde_json::json!({"released": true});
        let durable = finalize_release_dispatch(ReleaseDriverCompletion::Succeeded(&response));
        assert_eq!(durable.outcome(), "succeeded");
        assert_eq!(durable.response(), Some(&response));
        assert!(durable.safe_error().is_none());
    }

    #[tokio::test]
    async fn success_returns_exact_receipt_evidence() {
        let mut port = Recording {
            fleet: 2,
            failures: &[],
            effects: Vec::new(),
        };
        let receipt = adopt_release(&mut port, ReleaseTarget::Fleet)
            .await
            .unwrap();
        assert_eq!(receipt.evidence(), &"receipt");
        assert_eq!(
            port.effects,
            ["verify", "prepare", "dispatch", "observe", "finalize"]
        );
    }

    #[tokio::test]
    async fn every_effect_failure_stops_before_later_effects() {
        let cases = [
            (
                &["verify"][..],
                vec!["verify"],
                ReleaseError::Snapshot("verify"),
            ),
            (
                &["prepare"][..],
                vec!["verify", "prepare"],
                ReleaseError::Preparation("prepare"),
            ),
            (
                &["dispatch"][..],
                vec!["verify", "prepare", "dispatch", "quarantine"],
                ReleaseError::DispatchQuarantined("dispatch"),
            ),
            (
                &["dispatch", "quarantine"][..],
                vec!["verify", "prepare", "dispatch", "quarantine"],
                ReleaseError::DispatchQuarantineFailed {
                    dispatch: "dispatch",
                    quarantine: "quarantine",
                },
            ),
            (
                &["observe"][..],
                vec!["verify", "prepare", "dispatch", "observe"],
                ReleaseError::Finalization("observe"),
            ),
            (
                &["finalize"][..],
                vec!["verify", "prepare", "dispatch", "observe", "finalize"],
                ReleaseError::Finalization("finalize"),
            ),
        ];

        for (failures, expected_effects, expected_error) in cases {
            let mut port = Recording {
                fleet: 2,
                failures,
                effects: Vec::new(),
            };
            let error = adopt_release(&mut port, ReleaseTarget::Fleet)
                .await
                .expect_err("injected boundary must fail");
            assert_eq!(error, expected_error);
            assert_eq!(port.effects, expected_effects);
        }
    }

    struct RouteRecording {
        effects: Vec<String>,
        reload_fails: bool,
        recovery_fails: bool,
    }

    #[async_trait]
    impl ReleaseRoutePublicationPort for RouteRecording {
        type Error = &'static str;

        async fn write_route(
            &mut self,
            workshop_id: Uuid,
            _candidate: &[u8],
        ) -> Result<(), Self::Error> {
            self.effects.push(format!("write:{workshop_id}"));
            Ok(())
        }

        async fn write_generation(&mut self, _generation: &[u8]) -> Result<(), Self::Error> {
            self.effects.push("generation".into());
            Ok(())
        }

        async fn reload(&mut self, _digest: &str) -> Result<(), Self::Error> {
            self.effects.push("reload".into());
            (!self.reload_fails).then_some(()).ok_or("reload")
        }

        async fn restore_route(
            &mut self,
            workshop_id: Uuid,
            _previous: &[u8],
        ) -> Result<(), Self::Error> {
            self.effects.push(format!("restore:{workshop_id}"));
            (!self.recovery_fails).then_some(()).ok_or("recovery")
        }

        async fn restore_generation(
            &mut self,
            _previous: Option<&[u8]>,
        ) -> Result<(), Self::Error> {
            self.effects.push("restore-generation".into());
            (!self.recovery_fails).then_some(()).ok_or("recovery")
        }
    }

    #[tokio::test]
    async fn release_route_exchange_restores_every_route_after_reload_failure() {
        let first = Uuid::from_u128(1);
        let second = Uuid::from_u128(2);
        let candidates = vec![
            ReleaseRouteCandidate::new(first, b"first-old".into(), b"first-new".into()),
            ReleaseRouteCandidate::new(second, b"second-old".into(), b"second-new".into()),
        ];
        let mut port = RouteRecording {
            effects: Vec::new(),
            reload_fails: true,
            recovery_fails: false,
        };
        assert_eq!(
            publish_release_routes(&mut port, &candidates, b"generation", None, "digest").await,
            Err(ReleaseRoutePublicationError::Effect("reload"))
        );
        assert_eq!(
            port.effects,
            [
                format!("write:{first}"),
                format!("write:{second}"),
                "generation".into(),
                "reload".into(),
                format!("restore:{first}"),
                format!("restore:{second}"),
                "restore-generation".into(),
            ]
        );
    }
}
