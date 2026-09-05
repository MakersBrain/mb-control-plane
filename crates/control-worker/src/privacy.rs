//! Lease-fenced privacy retention, export, erasure, and cleanup orchestration.

use control_domain::IntegrationError;
use control_persistence::worker_privacy::{
    self, DataSubjectRequest, DataSubjectRequestKind, DataSubjectRequestStatus, ExportArtifact,
    ExportCleanupLease, ExportReservation, PrivacyPersistenceError, RetentionOutcome,
};
use control_persistence::{LeasedOperation, PersistenceError, Store, TenantStore};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;

use crate::privacy_client::PrivacyProcessorClient;

const MAX_EXPORT_WORKSHOPS: usize = 50;
const MAX_ERASURE_WORKSHOPS: usize = 500;
const MAX_EXPORT_CLEANUP_BATCH: i64 = 100;
const RETENTION_BATCH_SIZE: i32 = 200;
const EXPORT_OVERHEAD_BYTES: usize = 1024 * 1024;

/// Filesystem and cryptographic capability injected by root composition.
pub trait PrivacyArtifacts: Sync {
    /// Maximum permitted export plaintext size.
    fn maximum_export_bytes(&self) -> usize;
    /// Active export key identifier.
    fn export_key_id(&self) -> Result<String, IntegrationError>;
    /// Encrypts an export using `export_id` as AEAD context.
    fn encrypt_export(
        &self,
        export_id: Uuid,
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), IntegrationError>;
    /// Atomically stores encrypted export bytes and returns their exact reference.
    fn store_export(&self, export_id: Uuid, ciphertext: &[u8]) -> Result<String, IntegrationError>;
    /// Idempotently deletes one exact export artifact.
    fn delete_export(&self, artifact: &ExportArtifact) -> Result<(), IntegrationError>;
    /// Active erasure-lookup key identifier.
    fn lookup_key_id(&self) -> Result<String, IntegrationError>;
    /// Encrypts a subject lookup using the tombstone identifier as AEAD context.
    fn encrypt_lookup(
        &self,
        tombstone_id: Uuid,
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), IntegrationError>;
}

fn persistence_error(error: PrivacyPersistenceError) -> IntegrationError {
    match error {
        PrivacyPersistenceError::LeaseLost | PrivacyPersistenceError::Conflict => {
            IntegrationError::UnknownOutcome
        }
        PrivacyPersistenceError::NotFound => IntegrationError::NotFound,
        PrivacyPersistenceError::ContractDrift => IntegrationError::ContractDrift,
        PrivacyPersistenceError::Persistence(PersistenceError::AmbiguousCommit) => {
            IntegrationError::UnknownOutcome
        }
        PrivacyPersistenceError::Persistence(
            PersistenceError::Authorization
            | PersistenceError::Constraint
            | PersistenceError::Serialization
            | PersistenceError::Unavailable,
        ) => IntegrationError::Unavailable,
        PrivacyPersistenceError::Persistence(PersistenceError::NotFound) => {
            IntegrationError::NotFound
        }
    }
}

fn after_effect<T, E>(result: Result<T, E>) -> Result<T, IntegrationError> {
    result.map_err(|_| IntegrationError::UnknownOutcome)
}

/// Runs the singleton export-artifact cleanup workflow.
#[tracing::instrument(name = "worker.privacy.export_cleanup", skip_all)]
pub async fn cleanup_export_artifacts(
    store: &Store,
    lease_owner: &str,
    artifacts: &impl PrivacyArtifacts,
) -> Result<u64, IntegrationError> {
    let Some(lease) = worker_privacy::claim_export_cleanup(store, lease_owner)
        .await
        .map_err(persistence_error)?
    else {
        tracing::debug!("privacy export cleanup lease is held by another replica");
        return Ok(0);
    };
    let cleanup = cleanup_with_lease(store, &lease, artifacts).await;
    let release = worker_privacy::release_export_cleanup(store, &lease).await;
    match (cleanup, release) {
        (Err(error), _) => Err(error),
        (Ok(_), Err(error)) => Err(persistence_error(error)),
        (Ok(deleted), Ok(false)) => {
            tracing::warn!("privacy export cleanup lease was not current at release");
            Ok(deleted)
        }
        (Ok(deleted), Ok(true)) => Ok(deleted),
    }
}

async fn cleanup_with_lease(
    store: &Store,
    lease: &ExportCleanupLease,
    artifacts: &impl PrivacyArtifacts,
) -> Result<u64, IntegrationError> {
    worker_privacy::renew_export_cleanup(store, lease)
        .await
        .map_err(persistence_error)?;
    worker_privacy::purge_expired_exports(store)
        .await
        .map_err(persistence_error)?;
    let pending = worker_privacy::terminal_export_artifacts(store, MAX_EXPORT_CLEANUP_BATCH)
        .await
        .map_err(persistence_error)?;
    let mut deleted = 0_u64;
    for artifact in pending {
        worker_privacy::renew_export_cleanup(store, lease)
            .await
            .map_err(persistence_error)?;
        artifacts.delete_export(&artifact)?;
        worker_privacy::mark_export_artifact_purged(store, lease, &artifact)
            .await
            .map_err(persistence_error)?;
        deleted = deleted.saturating_add(1);
    }
    Ok(deleted)
}

/// Runs all bounded database-owned retention phases.
#[tracing::instrument(name = "worker.privacy.retention", skip_all, fields(operation.id = %operation.id, retention.phase = tracing::field::Empty))]
pub async fn retention(store: &Store, operation: &LeasedOperation) -> Result<(), IntegrationError> {
    let run_id = operation
        .payload
        .get("retention_run_id")
        .and_then(Value::as_str)
        .and_then(|value| Uuid::parse_str(value).ok())
        .ok_or(IntegrationError::ContractDrift)?;
    loop {
        let batch =
            worker_privacy::run_retention_batch(store, operation, run_id, RETENTION_BATCH_SIZE)
                .await
                .map_err(persistence_error)?;
        let phase = match batch.phase {
            worker_privacy::RetentionPhase::Invitations => "invitations",
            worker_privacy::RetentionPhase::MailDelivery => "mail_delivery",
            worker_privacy::RetentionPhase::Operations => "operations",
            worker_privacy::RetentionPhase::Complete => "complete",
        };
        tracing::Span::current().record("retention.phase", phase);
        tracing::debug!(
            retention.phase = phase,
            considered = batch.considered,
            affected = batch.affected,
            held = batch.held,
            "privacy retention batch committed"
        );
        match batch.outcome {
            RetentionOutcome::More => tokio::task::yield_now().await,
            RetentionOutcome::Complete => return Ok(()),
            RetentionOutcome::Rejected => return Err(IntegrationError::Rejected),
        }
    }
}

fn timestamp(value: OffsetDateTime) -> Result<String, IntegrationError> {
    value
        .format(&Rfc3339)
        .map_err(|_| IntegrationError::ContractDrift)
}

fn saved_receipt(journal: &Value, workshop: Uuid) -> Result<Option<&Value>, IntegrationError> {
    let Some(receipts) = journal.get("privacy_processor_receipts") else {
        return Ok(None);
    };
    let receipts = receipts
        .as_object()
        .ok_or(IntegrationError::ContractDrift)?;
    Ok(receipts.get(&workshop.to_string()))
}

trait ProcessorExportEffects {
    fn saved(&self, workshop: Uuid) -> Result<Option<Value>, IntegrationError>;
    async fn execute(
        &mut self,
        workshop: Uuid,
        remaining: usize,
    ) -> Result<Value, IntegrationError>;
    async fn record(&mut self, workshop: Uuid, receipt: &Value) -> Result<(), IntegrationError>;
}

struct DurableProcessorExports<'a> {
    store: &'a Store,
    operation: &'a LeasedOperation,
    request_id: Uuid,
    client: &'a PrivacyProcessorClient,
    journal: Value,
}

impl ProcessorExportEffects for DurableProcessorExports<'_> {
    fn saved(&self, workshop: Uuid) -> Result<Option<Value>, IntegrationError> {
        saved_receipt(&self.journal, workshop).map(|receipt| receipt.cloned())
    }

    async fn execute(
        &mut self,
        workshop: Uuid,
        remaining: usize,
    ) -> Result<Value, IntegrationError> {
        worker_privacy::verify_operation_lease(self.store, self.operation)
            .await
            .map_err(persistence_error)?;
        self.client
            .export(workshop, self.request_id, remaining)
            .await
    }

    async fn record(&mut self, workshop: Uuid, receipt: &Value) -> Result<(), IntegrationError> {
        // The processor has already accepted the request. No journaling
        // failure is safely retryable, including validation/constraint
        // failures that may mask a concurrent durable receipt.
        after_effect(
            worker_privacy::record_processor_receipt(self.store, self.operation, workshop, receipt)
                .await,
        )
    }
}

#[tracing::instrument(
    name = "worker.privacy.processor_exports",
    skip_all,
    fields(workshop.count = workshops.len())
)]
async fn processor_exports_with(
    effects: &mut impl ProcessorExportEffects,
    workshops: &[Uuid],
    maximum: usize,
) -> Result<Vec<Value>, IntegrationError> {
    let mut result = Vec::with_capacity(workshops.len());
    let mut remaining = maximum;
    for workshop in workshops {
        let receipt = match effects.saved(*workshop)? {
            Some(saved) => saved,
            None => {
                let receipt = effects.execute(*workshop, remaining).await?;
                // The immutable receipt is durable before the next external
                // effect, so replay skips every completed workshop.
                effects.record(*workshop, &receipt).await?;
                receipt
            }
        };
        let encoded = serde_json::to_vec(&receipt).map_err(|_| IntegrationError::ContractDrift)?;
        remaining = remaining
            .checked_sub(encoded.len())
            .ok_or(IntegrationError::TooLarge)?;
        result.push(receipt);
    }
    Ok(result)
}

async fn processor_exports(
    store: &Store,
    operation: &LeasedOperation,
    request: &DataSubjectRequest,
    workshops: &[Uuid],
    client: &PrivacyProcessorClient,
    maximum: usize,
) -> Result<Vec<Value>, IntegrationError> {
    let journal = worker_privacy::processor_receipts(store, operation)
        .await
        .map_err(persistence_error)?;
    processor_exports_with(
        &mut DurableProcessorExports {
            store,
            operation,
            request_id: request.id,
            client,
            journal,
        },
        workshops,
        maximum,
    )
    .await
}

trait ExportInputEffects {
    type Reservation;
    type Fleet;
    type Tenant;
    type Processor;

    async fn reserve(&mut self) -> Result<Option<Self::Reservation>, IntegrationError>;
    async fn fleet_snapshot(
        &mut self,
        reservation: &Self::Reservation,
    ) -> Result<Self::Fleet, IntegrationError>;
    async fn tenant_snapshot(
        &mut self,
        fleet: &Self::Fleet,
    ) -> Result<Self::Tenant, IntegrationError>;
    async fn processor_effects(
        &mut self,
        fleet: &Self::Fleet,
    ) -> Result<Self::Processor, IntegrationError>;
}

async fn collect_export_inputs<E: ExportInputEffects>(
    effects: &mut E,
) -> Result<Option<(E::Reservation, E::Fleet, E::Tenant, E::Processor)>, IntegrationError> {
    let Some(reservation) = effects.reserve().await? else {
        return Ok(None);
    };
    let fleet = effects.fleet_snapshot(&reservation).await?;
    let tenant = effects.tenant_snapshot(&fleet).await?;
    let processor = effects.processor_effects(&fleet).await?;
    Ok(Some((reservation, fleet, tenant, processor)))
}

trait ExportPublicationEffects {
    type Processed;
    type Encrypted;
    type Published;

    fn process_and_encrypt(
        &mut self,
    ) -> Result<(Self::Processed, Self::Encrypted), IntegrationError>;
    async fn verify_lease(&mut self) -> Result<(), IntegrationError>;
    fn publish_filesystem(
        &mut self,
        encrypted: &Self::Encrypted,
    ) -> Result<Self::Published, IntegrationError>;
    async fn record_evidence(
        &mut self,
        processed: &Self::Processed,
        encrypted: &Self::Encrypted,
        published: &Self::Published,
    ) -> Result<(), IntegrationError>;
    async fn finalize(&mut self) -> Result<(), IntegrationError>;
}

async fn publish_and_finalize_export<E: ExportPublicationEffects>(
    effects: &mut E,
) -> Result<(), IntegrationError> {
    let (processed, encrypted) = effects.process_and_encrypt()?;
    effects.verify_lease().await?;
    let published = after_effect(effects.publish_filesystem(&encrypted))?;
    after_effect(
        effects
            .record_evidence(&processed, &encrypted, &published)
            .await,
    )?;
    after_effect(effects.finalize().await)
}

struct ExportClaim {
    export_id: Uuid,
    storage_ref: String,
    key_id: String,
}

struct DurableExportInputs<'a, A> {
    store: &'a Store,
    tenant_store: &'a TenantStore,
    operation: &'a LeasedOperation,
    request: &'a DataSubjectRequest,
    client: &'a PrivacyProcessorClient,
    artifacts: &'a A,
    maximum: usize,
}

struct DurableExportPublication<'a, A> {
    store: &'a Store,
    operation: &'a LeasedOperation,
    request: &'a DataSubjectRequest,
    artifacts: &'a A,
    export_id: Uuid,
    reserved_ref: String,
    key_id: String,
    plaintext: Vec<u8>,
}

impl<A: PrivacyArtifacts> ExportPublicationEffects for DurableExportPublication<'_, A> {
    type Processed = (String, i64);
    type Encrypted = (Vec<u8>, Vec<u8>);
    type Published = String;

    fn process_and_encrypt(
        &mut self,
    ) -> Result<(Self::Processed, Self::Encrypted), IntegrationError> {
        if self.plaintext.is_empty() || self.plaintext.len() > self.artifacts.maximum_export_bytes()
        {
            return Err(IntegrationError::TooLarge);
        }
        let digest = format!("sha256:{:x}", Sha256::digest(&self.plaintext));
        let size = i64::try_from(self.plaintext.len()).map_err(|_| IntegrationError::TooLarge)?;
        let encrypted = self
            .artifacts
            .encrypt_export(self.export_id, &self.plaintext)?;
        Ok(((digest, size), encrypted))
    }

    async fn verify_lease(&mut self) -> Result<(), IntegrationError> {
        worker_privacy::verify_operation_lease(self.store, self.operation)
            .await
            .map_err(persistence_error)
    }

    fn publish_filesystem(
        &mut self,
        encrypted: &Self::Encrypted,
    ) -> Result<Self::Published, IntegrationError> {
        let stored = self.artifacts.store_export(self.export_id, &encrypted.1)?;
        if stored == self.reserved_ref {
            Ok(stored)
        } else {
            Err(IntegrationError::ContractDrift)
        }
    }

    async fn record_evidence(
        &mut self,
        processed: &Self::Processed,
        encrypted: &Self::Encrypted,
        published: &Self::Published,
    ) -> Result<(), IntegrationError> {
        worker_privacy::publish_export(
            self.store,
            self.operation,
            self.request.id,
            worker_privacy::PreparedExport {
                export_id: self.export_id,
                storage_ref: published,
                encryption_key_ref: &self.key_id,
                manifest_digest: &processed.0,
                nonce: &encrypted.0,
                plaintext_size: processed.1,
            },
        )
        .await
        .map_err(persistence_error)
    }

    async fn finalize(&mut self) -> Result<(), IntegrationError> {
        worker_privacy::complete_data_subject_request(
            self.store,
            self.operation,
            self.request,
            true,
        )
        .await
        .map_err(persistence_error)
    }
}

impl<A: PrivacyArtifacts> ExportInputEffects for DurableExportInputs<'_, A> {
    type Reservation = ExportClaim;
    type Fleet = worker_privacy::PrivacyExportSnapshot;
    type Tenant = Vec<worker_privacy::ExportMembership>;
    type Processor = Vec<Value>;

    async fn reserve(&mut self) -> Result<Option<Self::Reservation>, IntegrationError> {
        let key_id = self.artifacts.export_key_id()?;
        match worker_privacy::reserve_export(self.store, self.operation, self.request.id, &key_id)
            .await
            .map_err(persistence_error)?
        {
            ExportReservation::Preparing {
                export_id,
                storage_ref,
            } => Ok(Some(ExportClaim {
                export_id,
                storage_ref,
                key_id,
            })),
            ExportReservation::Published => Ok(None),
        }
    }

    async fn fleet_snapshot(
        &mut self,
        _reservation: &Self::Reservation,
    ) -> Result<Self::Fleet, IntegrationError> {
        worker_privacy::export_snapshot(
            self.store,
            self.operation,
            self.request,
            MAX_EXPORT_WORKSHOPS,
        )
        .await
        .map_err(persistence_error)
    }

    async fn tenant_snapshot(
        &mut self,
        fleet: &Self::Fleet,
    ) -> Result<Self::Tenant, IntegrationError> {
        worker_privacy::export_memberships(self.tenant_store, &fleet.membership_authority)
            .await
            .map_err(persistence_error)
    }

    async fn processor_effects(
        &mut self,
        fleet: &Self::Fleet,
    ) -> Result<Self::Processor, IntegrationError> {
        processor_exports(
            self.store,
            self.operation,
            self.request,
            &fleet.workshop_ids,
            self.client,
            self.maximum,
        )
        .await
    }
}

async fn prepare_export(
    store: &Store,
    tenant_store: &TenantStore,
    operation: &LeasedOperation,
    request: &DataSubjectRequest,
    client: &PrivacyProcessorClient,
    artifacts: &impl PrivacyArtifacts,
) -> Result<(), IntegrationError> {
    let maximum = artifacts
        .maximum_export_bytes()
        .checked_sub(EXPORT_OVERHEAD_BYTES)
        .ok_or(IntegrationError::TooLarge)?;
    let inputs = collect_export_inputs(&mut DurableExportInputs {
        store,
        tenant_store,
        operation,
        request,
        client,
        artifacts,
        maximum,
    })
    .await?;
    let Some((claim, snapshot, memberships, processor_exports)) = inputs else {
        return after_effect(
            worker_privacy::complete_data_subject_request(store, operation, request, true).await,
        );
    };
    let payload = json!({
        "format":"mb-gdpr-export-v1",
        "generated_at":timestamp(OffsetDateTime::now_utc())?,
        "request":{"id":request.id,"type":request_kind_name(request.kind),"scope":request.scope},
        "subject":{"id":request.subject_user_id,"email":snapshot.user.email,"display_name":snapshot.user.display_name,
          "locale":snapshot.user.locale,"created_at":timestamp(snapshot.user.created_at)?,
          "disabled_at":snapshot.user.disabled_at.map(timestamp).transpose()?},
        "external_identity":snapshot.identity.map(|row| -> Result<Value,IntegrationError> { Ok(json!({
          "issuer":row.issuer,"subject":row.subject,"linked_at":timestamp(row.linked_at)?,
          "disabled_at":row.disabled_at.map(timestamp).transpose()?})) }).transpose()?,
        "memberships":memberships.into_iter().map(|row| -> Result<Value,IntegrationError> { Ok(json!({
          "workshop_id":row.workshop_id,"workshop_name":row.workshop_name,"role":row.role,"status":row.status,
          "created_at":timestamp(row.created_at)?,"revoked_at":row.revoked_at.map(timestamp).transpose()?})) }).collect::<Result<Vec<_>,_>>()?,
        "rights_request_history":snapshot.request_history.into_iter().map(|row| -> Result<Value,IntegrationError> { Ok(json!({
          "id":row.id,"type":row.kind,"status":row.status,"requested_at":timestamp(row.requested_at)?,
          "completed_at":row.completed_at.map(timestamp).transpose()?})) }).collect::<Result<Vec<_>,_>>()?,
        "processor_manifest":snapshot.processor_tasks.into_iter().map(|row| json!({
          "processor":row.processor,"action":row.action,"state":row.state,"evidence_ref":row.evidence_ref})).collect::<Vec<_>>(),
        "processor_exports":processor_exports
    });
    let plaintext = serde_json::to_vec(&payload).map_err(|_| IntegrationError::ContractDrift)?;
    publish_and_finalize_export(&mut DurableExportPublication {
        store,
        operation,
        request,
        artifacts,
        export_id: claim.export_id,
        reserved_ref: claim.storage_ref,
        key_id: claim.key_id,
        plaintext,
    })
    .await
}

const fn request_kind_name(kind: DataSubjectRequestKind) -> &'static str {
    match kind {
        DataSubjectRequestKind::Access => "access",
        DataSubjectRequestKind::Erasure => "erasure",
        DataSubjectRequestKind::Rectification => "rectification",
        DataSubjectRequestKind::Portability => "portability",
        DataSubjectRequestKind::Restriction => "restriction",
        DataSubjectRequestKind::Objection => "objection",
    }
}

async fn prepare_erasure(
    store: &Store,
    operation: &LeasedOperation,
    request: &DataSubjectRequest,
    artifacts: &impl PrivacyArtifacts,
) -> Result<(), IntegrationError> {
    let subject = worker_privacy::erasure_subject(store, operation, request)
        .await
        .map_err(persistence_error)?;
    let workshops =
        worker_privacy::erasure_workshops(store, operation, request, MAX_ERASURE_WORKSHOPS)
            .await
            .map_err(persistence_error)?;
    let mut scopes = Vec::with_capacity(workshops.len() + 1);
    scopes.push((None, vec!["control".to_owned(), "rauthy".to_owned()]));
    for workshop in workshops {
        let mut required = vec!["odoo".to_owned(), "backups".to_owned()];
        if worker_privacy::documents_enabled(store, workshop)
            .await
            .map_err(persistence_error)?
        {
            required.insert(1, "paperless".to_owned());
        }
        scopes.push((Some(workshop), required));
    }
    let plaintext = serde_json::to_vec(&json!({
        "control_user_id":subject.user_id,"rauthy_subject":subject.external_subject
    }))
    .map_err(|_| IntegrationError::ContractDrift)?;
    let key_id = artifacts.lookup_key_id()?;
    for (workshop, required) in scopes {
        let reservation = worker_privacy::reserve_erasure_tombstone(
            store, operation, request, &subject, workshop, &required,
        )
        .await
        .map_err(persistence_error)?;
        if !reservation.lookup_exists {
            let (nonce, ciphertext) = artifacts.encrypt_lookup(reservation.id, &plaintext)?;
            worker_privacy::record_erasure_lookup(
                store,
                operation,
                request,
                reservation.id,
                worker_privacy::EncryptedErasureLookup {
                    key_id: &key_id,
                    nonce: &nonce,
                    ciphertext: &ciphertext,
                },
            )
            .await
            .map_err(persistence_error)?;
        }
    }
    Ok(())
}

/// Executes one exact data-subject request operation.
#[tracing::instrument(name = "worker.privacy.data_subject_request", skip_all, fields(operation.id = %operation.id))]
pub async fn data_subject_request(
    store: &Store,
    tenant_store: &TenantStore,
    operation: &LeasedOperation,
    client: &PrivacyProcessorClient,
    artifacts: &impl PrivacyArtifacts,
) -> Result<(), IntegrationError> {
    let request_id = operation
        .payload
        .get("request_id")
        .and_then(Value::as_str)
        .and_then(|value| Uuid::parse_str(value).ok())
        .ok_or(IntegrationError::ContractDrift)?;
    let target = operation
        .target_user_id
        .ok_or(IntegrationError::ContractDrift)?;
    let request = worker_privacy::data_subject_request(store, operation, request_id, target)
        .await
        .map_err(persistence_error)?;
    match request.status {
        DataSubjectRequestStatus::Completed => return Ok(()),
        DataSubjectRequestStatus::Rejected => return Err(IntegrationError::Rejected),
        DataSubjectRequestStatus::Approved | DataSubjectRequestStatus::Executing => {}
    }
    worker_privacy::verify_operation_lease(store, operation)
        .await
        .map_err(persistence_error)?;
    cleanup_export_artifacts(store, &operation.leased_by, artifacts).await?;
    if request.status == DataSubjectRequestStatus::Approved {
        worker_privacy::start_data_subject_request(store, operation, request.id)
            .await
            .map_err(persistence_error)?;
    }
    match request.kind {
        DataSubjectRequestKind::Restriction => {
            worker_privacy::apply_restriction(store, operation, &request)
                .await
                .map_err(persistence_error)?;
        }
        DataSubjectRequestKind::Erasure => {
            prepare_erasure(store, operation, &request, artifacts).await?
        }
        DataSubjectRequestKind::Access | DataSubjectRequestKind::Portability => {
            return prepare_export(store, tenant_store, operation, &request, client, artifacts)
                .await;
        }
        DataSubjectRequestKind::Rectification | DataSubjectRequestKind::Objection => {}
    }
    worker_privacy::complete_data_subject_request(
        store,
        operation,
        &request,
        matches!(
            request.kind,
            DataSubjectRequestKind::Access | DataSubjectRequestKind::Portability
        ),
    )
    .await
    .map_err(persistence_error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use tracing::field::{Field, Visit};
    use tracing::span::{Attributes, Id, Record};
    use tracing::{Event, Metadata, Subscriber};

    struct RecordingProcessor {
        journal: Value,
        events: Vec<String>,
        fail: Option<Uuid>,
        fail_record: Option<Uuid>,
    }

    struct RecordingInputs {
        events: Vec<&'static str>,
        fail_at: Option<&'static str>,
    }

    struct RecordingPublication {
        events: Vec<&'static str>,
        fail_at: &'static str,
    }

    impl ExportPublicationEffects for RecordingPublication {
        type Processed = ();
        type Encrypted = ();
        type Published = ();

        fn process_and_encrypt(&mut self) -> Result<((), ()), IntegrationError> {
            self.events.push("decrypt_encrypt_process");
            if self.fail_at == "crypto" {
                Err(IntegrationError::Unavailable)
            } else {
                Ok(((), ()))
            }
        }

        async fn verify_lease(&mut self) -> Result<(), IntegrationError> {
            self.events.push("exact_lease_verification");
            if self.fail_at == "lease" {
                Err(IntegrationError::Unavailable)
            } else {
                Ok(())
            }
        }

        fn publish_filesystem(&mut self, _: &()) -> Result<(), IntegrationError> {
            self.events.push("filesystem_publication");
            if self.fail_at == "filesystem" {
                Err(IntegrationError::Unavailable)
            } else {
                Ok(())
            }
        }

        async fn record_evidence(
            &mut self,
            _: &(),
            _: &(),
            _: &(),
        ) -> Result<(), IntegrationError> {
            self.events.push("receipt_evidence_recording");
            if self.fail_at == "evidence" {
                Err(IntegrationError::Unavailable)
            } else {
                Ok(())
            }
        }

        async fn finalize(&mut self) -> Result<(), IntegrationError> {
            self.events.push("finalize");
            if self.fail_at == "finalize" {
                Err(IntegrationError::Unavailable)
            } else {
                Ok(())
            }
        }
    }

    impl ExportInputEffects for RecordingInputs {
        type Reservation = ();
        type Fleet = ();
        type Tenant = ();
        type Processor = ();

        async fn reserve(&mut self) -> Result<Option<()>, IntegrationError> {
            self.events.push("reservation_claim_commit");
            if self.fail_at == Some("reserve") {
                Err(IntegrationError::Unavailable)
            } else {
                Ok(Some(()))
            }
        }

        async fn fleet_snapshot(&mut self, _: &()) -> Result<(), IntegrationError> {
            self.events.push("fleet_snapshot");
            if self.fail_at == Some("fleet") {
                Err(IntegrationError::Unavailable)
            } else {
                Ok(())
            }
        }

        async fn tenant_snapshot(&mut self, _: &()) -> Result<(), IntegrationError> {
            self.events.push("tenant_snapshot");
            if self.fail_at == Some("tenant") {
                Err(IntegrationError::Unavailable)
            } else {
                Ok(())
            }
        }

        async fn processor_effects(&mut self, _: &()) -> Result<(), IntegrationError> {
            self.events.push("processor_effect");
            if self.fail_at == Some("processor") {
                Err(IntegrationError::UnknownOutcome)
            } else {
                Ok(())
            }
        }
    }

    impl ProcessorExportEffects for RecordingProcessor {
        fn saved(&self, workshop: Uuid) -> Result<Option<Value>, IntegrationError> {
            saved_receipt(&self.journal, workshop).map(|receipt| receipt.cloned())
        }

        async fn execute(
            &mut self,
            workshop: Uuid,
            _remaining: usize,
        ) -> Result<Value, IntegrationError> {
            self.events.push(format!("execute:{workshop}"));
            if self.fail == Some(workshop) {
                return Err(IntegrationError::UnknownOutcome);
            }
            Ok(json!({"workshop_id":workshop}))
        }

        async fn record(
            &mut self,
            workshop: Uuid,
            _receipt: &Value,
        ) -> Result<(), IntegrationError> {
            self.events.push(format!("record:{workshop}"));
            if self.fail_record == Some(workshop) {
                Err(IntegrationError::UnknownOutcome)
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn persistence_ambiguity_and_lost_authority_are_unknown_outcomes() {
        assert_eq!(
            persistence_error(PrivacyPersistenceError::LeaseLost),
            IntegrationError::UnknownOutcome
        );
        assert_eq!(
            persistence_error(PrivacyPersistenceError::Conflict),
            IntegrationError::UnknownOutcome
        );
    }

    #[test]
    fn every_post_effect_failure_class_is_unknown() {
        for error in [
            IntegrationError::Unavailable,
            IntegrationError::ContractDrift,
            IntegrationError::Rejected,
            IntegrationError::NotFound,
            IntegrationError::Unauthorized,
        ] {
            assert_eq!(
                after_effect::<(), _>(Err(error)),
                Err(IntegrationError::UnknownOutcome)
            );
        }
    }

    #[test]
    fn receipt_lookup_is_exactly_workshop_scoped() {
        let workshop = Uuid::new_v4();
        let other = Uuid::new_v4();
        let journal = json!({"privacy_processor_receipts":{workshop.to_string():{"ok":true}}});
        assert_eq!(
            saved_receipt(&journal, workshop).unwrap(),
            Some(&json!({"ok":true}))
        );
        assert!(saved_receipt(&journal, other).unwrap().is_none());
    }

    #[tokio::test]
    async fn each_processor_receipt_is_recorded_before_the_next_effect() {
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        let mut effects = RecordingProcessor {
            journal: json!({}),
            events: Vec::new(),
            fail: None,
            fail_record: None,
        };
        processor_exports_with(&mut effects, &[first, second], 4096)
            .await
            .unwrap();
        assert_eq!(
            effects.events,
            vec![
                format!("execute:{first}"),
                format!("record:{first}"),
                format!("execute:{second}"),
                format!("record:{second}"),
            ]
        );
    }

    #[tokio::test]
    async fn durable_receipts_skip_completed_effects_after_partial_failure() {
        let completed = Uuid::new_v4();
        let pending = Uuid::new_v4();
        let mut effects = RecordingProcessor {
            journal: json!({"privacy_processor_receipts":{
                completed.to_string(): {"workshop_id":completed}
            }}),
            events: Vec::new(),
            fail: Some(pending),
            fail_record: None,
        };
        assert_eq!(
            processor_exports_with(&mut effects, &[completed, pending], 4096).await,
            Err(IntegrationError::UnknownOutcome)
        );
        assert_eq!(effects.events, vec![format!("execute:{pending}")]);
    }

    #[tokio::test]
    async fn receipt_record_failure_is_unknown_and_prevents_the_next_processor_effect() {
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        let mut effects = RecordingProcessor {
            journal: json!({}),
            events: Vec::new(),
            fail: None,
            fail_record: Some(first),
        };
        assert_eq!(
            processor_exports_with(&mut effects, &[first, second], 134_217_728).await,
            Err(IntegrationError::UnknownOutcome)
        );
        assert_eq!(
            effects.events,
            vec![format!("execute:{first}"), format!("record:{first}")]
        );
    }

    #[tokio::test]
    async fn production_export_input_seam_short_circuits_every_failed_boundary() {
        for (fault, expected) in [
            ("reserve", vec!["reservation_claim_commit"]),
            ("fleet", vec!["reservation_claim_commit", "fleet_snapshot"]),
            (
                "tenant",
                vec![
                    "reservation_claim_commit",
                    "fleet_snapshot",
                    "tenant_snapshot",
                ],
            ),
            (
                "processor",
                vec![
                    "reservation_claim_commit",
                    "fleet_snapshot",
                    "tenant_snapshot",
                    "processor_effect",
                ],
            ),
        ] {
            let mut effects = RecordingInputs {
                events: Vec::new(),
                fail_at: Some(fault),
            };
            assert!(collect_export_inputs(&mut effects).await.is_err());
            assert_eq!(effects.events, expected);
        }
    }

    #[tokio::test]
    async fn production_publication_seam_short_circuits_every_failed_boundary() {
        let order = [
            "decrypt_encrypt_process",
            "exact_lease_verification",
            "filesystem_publication",
            "receipt_evidence_recording",
            "finalize",
        ];
        for (fault, expected_len) in [
            ("crypto", 1),
            ("lease", 2),
            ("filesystem", 3),
            ("evidence", 4),
            ("finalize", 5),
        ] {
            let mut effects = RecordingPublication {
                events: Vec::new(),
                fail_at: fault,
            };
            assert_eq!(
                publish_and_finalize_export(&mut effects).await,
                Err(if fault == "crypto" || fault == "lease" {
                    IntegrationError::Unavailable
                } else {
                    IntegrationError::UnknownOutcome
                })
            );
            assert_eq!(effects.events, order[..expected_len]);
        }
    }

    #[derive(Default)]
    struct Capture {
        next: AtomicU64,
        fields: Arc<Mutex<String>>,
    }

    struct FieldCapture<'a>(&'a Arc<Mutex<String>>);

    impl Visit for FieldCapture<'_> {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            if let Ok(mut captured) = self.0.lock() {
                captured.push_str(field.name());
                captured.push_str(&format!("={value:?};"));
            }
        }
    }

    impl Subscriber for Capture {
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, attributes: &Attributes<'_>) -> Id {
            attributes.record(&mut FieldCapture(&self.fields));
            Id::from_u64(self.next.fetch_add(1, Ordering::Relaxed) + 1)
        }
        fn record(&self, _: &Id, values: &Record<'_>) {
            values.record(&mut FieldCapture(&self.fields));
        }
        fn record_follows_from(&self, _: &Id, _: &Id) {}
        fn event(&self, event: &Event<'_>) {
            event.record(&mut FieldCapture(&self.fields));
        }
        fn enter(&self, _: &Id) {}
        fn exit(&self, _: &Id) {}
    }

    #[tokio::test]
    async fn production_processor_span_excludes_receipts_and_secret_payloads() {
        use tracing::instrument::WithSubscriber as _;

        let sentinel = format!("secret-sentinel-{}", Uuid::new_v4());
        let workshop = Uuid::new_v4();
        let fields = Arc::new(Mutex::new(String::new()));
        let subscriber = Capture {
            next: AtomicU64::new(0),
            fields: fields.clone(),
        };
        let mut effects = RecordingProcessor {
            journal: json!({"privacy_processor_receipts":{
                workshop.to_string(): {"private":sentinel}
            }}),
            events: Vec::new(),
            fail: None,
            fail_record: None,
        };
        processor_exports_with(&mut effects, &[workshop], 134_217_728)
            .with_subscriber(subscriber)
            .await
            .unwrap();
        let captured = fields.lock().expect("capture lock");
        assert_eq!(&*captured, "workshop.count=1;");
        assert!(!captured.contains(&sentinel));
        assert!(!captured.contains("private"));
    }
}
