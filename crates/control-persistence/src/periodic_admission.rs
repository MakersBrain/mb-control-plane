use async_trait::async_trait;
use sqlx::PgPool;
use uuid::Uuid;

use super::Store;
use crate::{PersistenceError, W3cTraceContext};

const PAGE_SIZE: i32 = 500;
const MAX_PAGES_PER_TICK: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
enum AdmissionPage {
    WebshopDomain {
        trace_parent: Option<String>,
        trace_state: Option<String>,
    },
    WebshopEmailDomain {
        trace_parent: Option<String>,
        trace_state: Option<String>,
    },
    Tenant {
        domain: String,
        trace_parent: Option<String>,
        trace_state: Option<String>,
    },
}

#[async_trait]
trait AdmissionPageSource {
    async fn admit_page(&self, page: AdmissionPage) -> Result<usize, PersistenceError>;
}

struct PostgresAdmissionPageSource<'a> {
    pool: &'a PgPool,
}

#[async_trait]
impl AdmissionPageSource for PostgresAdmissionPageSource<'_> {
    async fn admit_page(&self, page: AdmissionPage) -> Result<usize, PersistenceError> {
        let admitted = match page {
            AdmissionPage::WebshopDomain {
                trace_parent,
                trace_state,
            } => sqlx::query_as::<_, (Uuid, Uuid, Uuid)>(
                "select operation_id,workshop_id,domain_id
                       from control.admit_due_webshop_domain_reconciliations($1,$2,$3)",
            )
            .bind(PAGE_SIZE)
            .bind(trace_parent)
            .bind(trace_state)
            .fetch_all(self.pool)
            .await
            .map_err(PersistenceError::from)?
            .len(),
            AdmissionPage::WebshopEmailDomain {
                trace_parent,
                trace_state,
            } => sqlx::query_as::<_, (Uuid, Uuid, Uuid)>(
                "select operation_id,workshop_id,email_domain_id
                       from control.admit_due_webshop_email_domain_reconciliations($1,$2,$3)",
            )
            .bind(PAGE_SIZE)
            .bind(trace_parent)
            .bind(trace_state)
            .fetch_all(self.pool)
            .await
            .map_err(PersistenceError::from)?
            .len(),
            AdmissionPage::Tenant {
                domain,
                trace_parent,
                trace_state,
            } => sqlx::query_as::<_, (Uuid, Uuid)>(
                "select operation_id,workshop_id
                       from control.admit_due_tenant_reconciliations($1,$2,$3,$4)",
            )
            .bind(PAGE_SIZE)
            .bind(domain)
            .bind(trace_parent)
            .bind(trace_state)
            .fetch_all(self.pool)
            .await
            .map_err(PersistenceError::from)?
            .len(),
        };
        Ok(admitted)
    }
}

/// Bounded database capability for periodic fleet admission.
///
/// Callers can select a workflow but cannot execute arbitrary fleet SQL or
/// alter the per-page and per-tick bounds.
pub struct PeriodicAdmission<'a> {
    source: PostgresAdmissionPageSource<'a>,
}

impl Store {
    /// Returns the bounded periodic-admission capability for this store.
    pub fn periodic_admission(&self) -> PeriodicAdmission<'_> {
        PeriodicAdmission {
            source: PostgresAdmissionPageSource { pool: self.pool() },
        }
    }
}

impl PeriodicAdmission<'_> {
    /// Admits a bounded set of due webshop-domain reconciliations.
    pub async fn webshop_domains(&self, trace: W3cTraceContext) -> Result<usize, PersistenceError> {
        admit_webshop_domains(&self.source, trace).await
    }

    /// Admits a bounded set of due webshop-email-domain reconciliations.
    pub async fn webshop_email_domains(
        &self,
        trace: W3cTraceContext,
    ) -> Result<usize, PersistenceError> {
        admit_webshop_email_domains(&self.source, trace).await
    }

    /// Admits a bounded set of due tenant reconciliations for `domain`.
    pub async fn tenants(
        &self,
        domain: &str,
        trace: W3cTraceContext,
    ) -> Result<usize, PersistenceError> {
        admit_tenants(&self.source, domain, trace).await
    }
}

async fn admit_webshop_domains(
    source: &impl AdmissionPageSource,
    trace: W3cTraceContext,
) -> Result<usize, PersistenceError> {
    admit_pages(
        source,
        AdmissionPage::WebshopDomain {
            trace_parent: trace.trace_parent,
            trace_state: trace.trace_state,
        },
    )
    .await
}

async fn admit_webshop_email_domains(
    source: &impl AdmissionPageSource,
    trace: W3cTraceContext,
) -> Result<usize, PersistenceError> {
    admit_pages(
        source,
        AdmissionPage::WebshopEmailDomain {
            trace_parent: trace.trace_parent,
            trace_state: trace.trace_state,
        },
    )
    .await
}

async fn admit_tenants(
    source: &impl AdmissionPageSource,
    domain: &str,
    trace: W3cTraceContext,
) -> Result<usize, PersistenceError> {
    admit_pages(
        source,
        AdmissionPage::Tenant {
            domain: domain.to_owned(),
            trace_parent: trace.trace_parent,
            trace_state: trace.trace_state,
        },
    )
    .await
}

async fn admit_pages(
    source: &impl AdmissionPageSource,
    page: AdmissionPage,
) -> Result<usize, PersistenceError> {
    let mut admitted = 0;
    // A zero-row page can consist entirely of same-window idempotency
    // conflicts, so every tick advances a fixed number of durable-cursor pages.
    for _ in 0..MAX_PAGES_PER_TICK {
        admitted += source.admit_page(page.clone()).await?;
    }
    Ok(admitted)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    #[derive(Default)]
    struct RecordingPageSource {
        pages: Mutex<Vec<AdmissionPage>>,
    }

    #[async_trait]
    impl AdmissionPageSource for RecordingPageSource {
        async fn admit_page(&self, page: AdmissionPage) -> Result<usize, PersistenceError> {
            self.pages.lock().unwrap().push(page);
            Ok(1)
        }
    }

    fn trace() -> W3cTraceContext {
        W3cTraceContext {
            trace_parent: Some("trace-parent".into()),
            trace_state: Some("trace-state".into()),
        }
    }

    #[tokio::test]
    async fn webshop_domain_admission_uses_only_bounded_domain_pages() {
        let source = RecordingPageSource::default();

        admit_webshop_domains(&source, trace()).await.unwrap();

        assert_eq!(
            *source.pages.lock().unwrap(),
            vec![
                AdmissionPage::WebshopDomain {
                    trace_parent: Some("trace-parent".into()),
                    trace_state: Some("trace-state".into()),
                };
                MAX_PAGES_PER_TICK
            ]
        );
    }

    #[tokio::test]
    async fn webshop_email_domain_admission_uses_only_bounded_email_domain_pages() {
        let source = RecordingPageSource::default();

        admit_webshop_email_domains(&source, trace()).await.unwrap();

        assert_eq!(
            *source.pages.lock().unwrap(),
            vec![
                AdmissionPage::WebshopEmailDomain {
                    trace_parent: Some("trace-parent".into()),
                    trace_state: Some("trace-state".into()),
                };
                MAX_PAGES_PER_TICK
            ]
        );
    }

    #[tokio::test]
    async fn tenant_admission_uses_only_bounded_tenant_pages() {
        let source = RecordingPageSource::default();

        admit_tenants(&source, "tenant.example.test", trace())
            .await
            .unwrap();

        assert_eq!(
            *source.pages.lock().unwrap(),
            vec![
                AdmissionPage::Tenant {
                    domain: "tenant.example.test".into(),
                    trace_parent: Some("trace-parent".into()),
                    trace_state: Some("trace-state".into()),
                };
                MAX_PAGES_PER_TICK
            ]
        );
    }

    #[tokio::test]
    async fn admission_reports_the_sum_of_all_bounded_pages() {
        let source = RecordingPageSource::default();

        let admitted = admit_webshop_domains(&source, trace()).await.unwrap();

        assert_eq!(admitted, MAX_PAGES_PER_TICK);
    }
}
