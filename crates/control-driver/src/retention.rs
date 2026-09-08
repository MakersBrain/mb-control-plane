//! Bounded retention for immutable route-set and release generations.

use async_trait::async_trait;

/// Hard upper bound for a single retention discovery page.
pub const MAXIMUM_RETENTION_PAGE: usize = 128;
/// Hard upper bound for pages processed in one supervised run.
pub const MAXIMUM_RETENTION_PAGES: usize = 64;

/// Bounded summary from one retention run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RetentionSummary {
    /// Candidates claimed and deleted.
    pub deleted: usize,
    /// Pages read, including a final empty page.
    pub pages: usize,
}

/// Failure preserving the exact candidate or claim at the ownership boundary.
#[derive(Debug, PartialEq, Eq)]
pub enum RetentionFailure<D, C, E> {
    /// Discovery failed before a new claim was created.
    Discovery(E),
    /// Claiming failed before ownership transferred, preserving the candidate identity.
    Claim {
        /// Exact candidate whose claim did not complete.
        candidate: D,
        /// Bounded claim failure.
        source: E,
    },
    /// A claimed generation could not be deleted or durably finalized.
    Claimed {
        /// Exact claim that remains responsible for reconciliation.
        claim: C,
        /// Bounded failure.
        source: E,
    },
    /// Pagination did not terminate within the protocol bound.
    PageBoundExceeded,
}

/// Named immutable-generation retention capability.
#[async_trait]
pub trait RetentionPort {
    /// Stable keyset cursor.
    type Cursor: Send;
    /// Candidate returned by bounded discovery.
    type Candidate: Send;
    /// Opaque durable deletion claim.
    type Claim: Send;
    /// Concrete bounded failure.
    type Error: Send;

    /// Reads one keyset page and the next cursor, never an offset page.
    async fn discover(
        &mut self,
        cursor: Option<&Self::Cursor>,
        maximum: usize,
    ) -> Result<(Vec<Self::Candidate>, Option<Self::Cursor>), Self::Error>;
    /// Claims exact candidate identity and content evidence.
    async fn claim(&mut self, candidate: &Self::Candidate) -> Result<Self::Claim, Self::Error>;
    /// Deletes at most one descriptor-authenticated generation for the claim.
    async fn delete_one(&mut self, claim: &Self::Claim) -> Result<(), Self::Error>;
    /// Durably records completion for the same opaque claim.
    async fn finish(&mut self, claim: &Self::Claim) -> Result<(), Self::Error>;
}

/// Runs one bounded, supervised retention pass.
///
/// # Errors
///
/// Stops immediately on discovery, claim, deletion, or finalization failure.
/// Claim failures return the exact unclaimed candidate; deletion/finalization
/// failures return the still-owned exact claim.
pub async fn retain_generations<P: RetentionPort + Send>(
    port: &mut P,
) -> Result<RetentionSummary, RetentionFailure<P::Candidate, P::Claim, P::Error>> {
    let mut summary = RetentionSummary::default();
    let mut cursor = None;
    for _ in 0..MAXIMUM_RETENTION_PAGES {
        let (candidates, next) = port
            .discover(cursor.as_ref(), MAXIMUM_RETENTION_PAGE)
            .await
            .map_err(RetentionFailure::Discovery)?;
        summary.pages += 1;
        let empty = candidates.is_empty();
        for candidate in candidates {
            let claim = match port.claim(&candidate).await {
                Ok(claim) => claim,
                Err(source) => return Err(RetentionFailure::Claim { candidate, source }),
            };
            if let Err(source) = port.delete_one(&claim).await {
                return Err(RetentionFailure::Claimed { claim, source });
            }
            if let Err(source) = port.finish(&claim).await {
                return Err(RetentionFailure::Claimed { claim, source });
            }
            summary.deleted += 1;
        }
        if empty || next.is_none() {
            return Ok(summary);
        }
        cursor = next;
    }
    Err(RetentionFailure::PageBoundExceeded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum FailurePoint {
        Discovery,
        Claim,
        Delete,
        Finish,
    }

    struct Recording {
        page: usize,
        effects: Vec<String>,
        failure: Option<FailurePoint>,
        endless: bool,
    }

    #[async_trait]
    impl RetentionPort for Recording {
        type Cursor = usize;
        type Candidate = usize;
        type Claim = usize;
        type Error = &'static str;

        async fn discover(
            &mut self,
            cursor: Option<&usize>,
            maximum: usize,
        ) -> Result<(Vec<usize>, Option<usize>), Self::Error> {
            assert_eq!(maximum, MAXIMUM_RETENTION_PAGE);
            assert_eq!(cursor.copied(), (self.page > 0).then_some(self.page));
            self.effects.push(format!("discover:{}", self.page));
            if self.failure == Some(FailurePoint::Discovery) {
                return Err("discovery");
            }
            self.page += 1;
            if self.endless || self.page <= 2 {
                Ok((vec![self.page], Some(self.page)))
            } else {
                Ok((Vec::new(), None))
            }
        }
        async fn claim(&mut self, candidate: &usize) -> Result<usize, Self::Error> {
            self.effects.push(format!("claim:{candidate}"));
            if self.failure == Some(FailurePoint::Claim) {
                Err("claim")
            } else {
                Ok(*candidate)
            }
        }
        async fn delete_one(&mut self, claim: &usize) -> Result<(), Self::Error> {
            self.effects.push(format!("delete:{claim}"));
            if self.failure == Some(FailurePoint::Delete) {
                Err("delete")
            } else {
                Ok(())
            }
        }
        async fn finish(&mut self, claim: &usize) -> Result<(), Self::Error> {
            self.effects.push(format!("finish:{claim}"));
            if self.failure == Some(FailurePoint::Finish) {
                Err("finish")
            } else {
                Ok(())
            }
        }
    }

    fn recording(failure: Option<FailurePoint>, endless: bool) -> Recording {
        Recording {
            page: 0,
            effects: Vec::new(),
            failure,
            endless,
        }
    }

    #[tokio::test]
    async fn retention_uses_bounded_keyset_pages_and_one_generation_claims() {
        let mut port = recording(None, false);
        let summary = retain_generations(&mut port).await.unwrap();
        assert_eq!(
            summary,
            RetentionSummary {
                deleted: 2,
                pages: 3
            }
        );
        assert_eq!(
            port.effects,
            [
                "discover:0",
                "claim:1",
                "delete:1",
                "finish:1",
                "discover:1",
                "claim:2",
                "delete:2",
                "finish:2",
                "discover:2"
            ]
        );
    }

    #[tokio::test]
    async fn discovery_failure_stops_before_claiming() {
        let mut port = recording(Some(FailurePoint::Discovery), false);

        assert_eq!(
            retain_generations(&mut port).await,
            Err(RetentionFailure::Discovery("discovery"))
        );
        assert_eq!(port.effects, ["discover:0"]);
    }

    #[tokio::test]
    async fn deletion_failure_returns_the_owned_claim() {
        let mut port = recording(Some(FailurePoint::Delete), false);

        assert_eq!(
            retain_generations(&mut port).await,
            Err(RetentionFailure::Claimed {
                claim: 1,
                source: "delete",
            })
        );
        assert_eq!(port.effects, ["discover:0", "claim:1", "delete:1"]);
    }

    #[tokio::test]
    async fn claim_failure_returns_the_unclaimed_candidate() {
        let mut port = recording(Some(FailurePoint::Claim), false);

        assert_eq!(
            retain_generations(&mut port).await,
            Err(RetentionFailure::Claim {
                candidate: 1,
                source: "claim",
            })
        );
        assert_eq!(port.effects, ["discover:0", "claim:1"]);
    }

    #[tokio::test]
    async fn finalization_failure_returns_the_owned_claim() {
        let mut port = recording(Some(FailurePoint::Finish), false);

        assert_eq!(
            retain_generations(&mut port).await,
            Err(RetentionFailure::Claimed {
                claim: 1,
                source: "finish",
            })
        );
        assert_eq!(
            port.effects,
            ["discover:0", "claim:1", "delete:1", "finish:1"]
        );
    }

    #[tokio::test]
    async fn endless_keyset_pages_stop_at_the_page_bound() {
        let mut port = recording(None, true);

        assert_eq!(
            retain_generations(&mut port).await,
            Err(RetentionFailure::PageBoundExceeded)
        );
        assert_eq!(port.page, MAXIMUM_RETENTION_PAGES);
    }
}
