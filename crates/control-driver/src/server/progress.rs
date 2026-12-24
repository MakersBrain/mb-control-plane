//! Live progress of the operation a request belongs to.
//!
//! Progress is shown to the workshop owner and decides nothing, so a report
//! that cannot be made is logged and never fails the work itself.

use std::convert::Infallible;

use super::*;

/// Share of the bar at which Odoo starts, and ends, setting up its modules.
const MODULES_START: i16 = 10;
const MODULES_END: i16 = 85;

/// The leased operation named by the worker's request headers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct OperationProgress {
    workshop: Uuid,
    lease: Option<(Uuid, i32)>,
}

impl OperationProgress {
    pub(super) fn from_headers(workshop: Uuid, headers: &HeaderMap) -> Self {
        let header = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
        let operation =
            header("x-control-operation-id").and_then(|value| Uuid::parse_str(value).ok());
        let attempt =
            header("x-control-operation-attempt").and_then(|value| value.parse::<i32>().ok());
        Self {
            workshop,
            lease: operation.zip(attempt),
        }
    }

    pub(super) async fn report(
        self,
        state: &DriverState,
        percent: i16,
        phase: &str,
        message: &str,
    ) {
        let Some((operation, attempt)) = self.lease else {
            return;
        };
        if let Err(error) = control_persistence::driver_postgres::record_operation_progress(
            &state.persistence.tenant_ledger,
            self.workshop,
            operation,
            attempt,
            percent,
            phase,
            message,
        )
        .await
        {
            tracing::warn!(%operation, %error, "operation progress was not recorded");
        }
    }

    /// Reports the modules Odoo has set up in `container` until it is dropped.
    pub(super) async fn follow_odoo(self, state: &DriverState, container: &str) -> Infallible {
        let mut reported = MODULES_START;
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let Some((done, total)) = docker_log_tail(state, container)
                .await
                .ok()
                .and_then(|log| loading_module(&log))
            else {
                continue;
            };
            let percent = modules_percent(done, total);
            // Odoo can go over its modules more than once: never move back.
            if percent > reported {
                reported = percent;
                let message = format!("Setting up Odoo: module {done} of {total}");
                self.report(state, percent, "modules", &message).await;
            }
        }
    }
}

/// Finds the last `Loading module NAME (12/92)` in Odoo's log. The pass over
/// `base` alone, `(1/1)`, says nothing about the whole and is left out.
fn loading_module(log: &str) -> Option<(u32, u32)> {
    log.lines().rev().find_map(|line| {
        let (_, module) = line.split_once("Loading module ")?;
        let (_, position) = module.split_once(" (")?;
        let (done, total) = position.split_once(')')?.0.split_once('/')?;
        let (done, total) = (done.parse().ok()?, total.parse().ok()?);
        (total > 1 && (1..=total).contains(&done)).then_some((done, total))
    })
}

fn modules_percent(done: u32, total: u32) -> i16 {
    let span = f64::from(MODULES_END - MODULES_START);
    let share = f64::from(done) / f64::from(total);
    #[allow(clippy::cast_possible_truncation)]
    let gained = (span * share.clamp(0.0, 1.0)) as i16;
    MODULES_START + gained
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOG: &str = "\
2026-12-24 16:05:37,571 1 INFO mb_1 odoo.modules.loading: Loading module base (1/1) \n\
2026-12-24 16:05:49,409 1 INFO mb_1 odoo.modules.loading: loading 92 modules... \n\
2026-12-24 16:07:03,327 1 INFO mb_1 odoo.modules.loading: Loading module sale_mrp (90/92) \n\
2026-12-24 16:07:03,500 1 INFO mb_1 odoo.modules.registry: module sale_mrp: creating or updating database tables \n";

    #[test]
    fn the_last_module_line_is_the_position() {
        assert_eq!(loading_module(LOG), Some((90, 92)));
    }

    #[test]
    fn the_base_pass_and_unrelated_lines_are_not_a_position() {
        for log in [
            "",
            "odoo.modules.loading: Loading module base (1/1)",
            "odoo.modules.loading: loading 92 modules...",
            "Loading module x (0/92)",
            "Loading module x (93/92)",
            "Loading module x (a/b)",
            "Loading module x (1",
        ] {
            assert_eq!(loading_module(log), None, "{log}");
        }
    }

    #[test]
    fn modules_fill_their_share_of_the_bar() {
        assert_eq!(modules_percent(92, 92), MODULES_END);
        let steps: Vec<_> = (1..=92).map(|done| modules_percent(done, 92)).collect();
        assert!(steps.is_sorted());
        assert!(
            steps
                .iter()
                .all(|step| (MODULES_START..=MODULES_END).contains(step))
        );
    }

    #[test]
    fn a_request_without_a_lease_reports_nothing() {
        let workshop = Uuid::from_u128(1);
        let mut headers = HeaderMap::new();
        assert_eq!(
            OperationProgress::from_headers(workshop, &headers).lease,
            None
        );
        let operation = Uuid::from_u128(2);
        headers.insert(
            "x-control-operation-id",
            operation.to_string().parse().unwrap(),
        );
        assert_eq!(
            OperationProgress::from_headers(workshop, &headers).lease,
            None
        );
        headers.insert("x-control-operation-attempt", "3".parse().unwrap());
        assert_eq!(
            OperationProgress::from_headers(workshop, &headers).lease,
            Some((operation, 3))
        );
    }
}
