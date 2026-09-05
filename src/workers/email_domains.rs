use std::time::Duration;

use control_worker::email_domains::{EmailDomainObservation, EmailDomainProvider};
use uuid::Uuid;

use crate::domain::IntegrationError;
use crate::integrations::scaleway_tem::ScalewayTemDomainClient;
use crate::persistence::{LeasedOperation, Store, TenantStore};

struct ScalewayEmailDomains {
    client: ScalewayTemDomainClient,
    topic_arn: String,
}

impl ScalewayEmailDomains {
    fn load() -> Result<Self, IntegrationError> {
        let token = crate::runtime_secret::required("CONTROL_MAIL_SCW_SECRET_KEY")
            .map_err(|_| IntegrationError::ContractDrift)?;
        let project = crate::runtime_secret::required_configuration("CONTROL_MAIL_SCW_PROJECT_ID")
            .map_err(|_| IntegrationError::ContractDrift)?
            .parse()
            .map_err(|_| IntegrationError::ContractDrift)?;
        let topic_arn = crate::runtime_secret::required_configuration("CONTROL_MAIL_SNS_TOPIC_ARN")
            .map_err(|_| IntegrationError::ContractDrift)?;
        Ok(Self {
            client: ScalewayTemDomainClient::new(token, project, Duration::from_secs(20))?,
            topic_arn,
        })
    }
}

impl EmailDomainProvider for ScalewayEmailDomains {
    async fn create(&self, name: &str) -> Result<EmailDomainObservation, IntegrationError> {
        self.client.create(name).await.map(map_observation)
    }

    async fn check(&self, id: Uuid) -> Result<(), IntegrationError> {
        self.client.check(id).await
    }

    async fn observe(&self, id: Uuid) -> Result<EmailDomainObservation, IntegrationError> {
        self.client.observe(id).await.map(map_observation)
    }

    async fn revoke(&self, id: Uuid) -> Result<(), IntegrationError> {
        self.client.revoke(id).await
    }

    async fn delete_webhook(&self, id: Uuid) -> Result<(), IntegrationError> {
        self.client.delete_webhook(id).await
    }

    async fn ensure_webhook(&self, domain: Uuid, name: &str) -> Result<Uuid, IntegrationError> {
        self.client
            .ensure_webhook(domain, &self.topic_arn, name)
            .await
    }
}

fn map_observation(
    value: crate::integrations::scaleway_tem::EmailDomainObservation,
) -> EmailDomainObservation {
    EmailDomainObservation {
        id: value.id,
        name: value.name,
        status: value.status,
        records: value.records,
        verification: value.verification,
    }
}

pub(crate) async fn run(
    store: &Store,
    tenant_store: &TenantStore,
    operation: &LeasedOperation,
) -> Result<(), IntegrationError> {
    control_worker::email_domains::run(
        store,
        tenant_store,
        operation,
        &ScalewayEmailDomains::load()?,
        crate::telemetry::current_trace_context(),
    )
    .await
}

pub(crate) async fn failed(
    tenant_store: &TenantStore,
    operation: &LeasedOperation,
) -> Result<(), IntegrationError> {
    control_worker::email_domains::failed(tenant_store, operation).await
}
