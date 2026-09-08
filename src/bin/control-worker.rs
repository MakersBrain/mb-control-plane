use std::process::ExitCode;

use control_runtime_secrets::SecretString;
use control_worker::config::{
    WorkerApplication, WorkerApplicationFactory, WorkerConfigError, WorkerRuntimeInputs,
    WorkerStartupInputs,
};

fn prepare_privacy_crypto(
    inputs: Option<control_privacy_crypto::PrivacyCryptoInputs>,
) -> Result<Option<control_privacy_crypto::PrivacyCrypto>, WorkerConfigError> {
    inputs
        .map(control_privacy_crypto::PrivacyCrypto::from_inputs)
        .transpose()
        .map_err(|_| WorkerConfigError::RuntimeAdapter)
}

struct RootApplicationFactory {
    service_name: &'static str,
}

async fn construct_after_preparation<
    Runtime,
    Telemetry,
    Store,
    Prepare,
    Initialize,
    Connect,
    Future,
>(
    prepare: Prepare,
    initialize_telemetry: Initialize,
    connect_database: Connect,
) -> Result<(Store, Runtime, Telemetry), WorkerConfigError>
where
    Prepare: FnOnce() -> Result<Runtime, WorkerConfigError>,
    Initialize: FnOnce() -> Result<Telemetry, WorkerConfigError>,
    Connect: FnOnce() -> Future,
    Future: std::future::Future<Output = Result<Store, WorkerConfigError>>,
{
    let runtime = prepare()?;
    let telemetry = initialize_telemetry()?;
    let store = connect_database().await?;
    Ok((store, runtime, telemetry))
}

#[async_trait::async_trait]
impl WorkerApplicationFactory for RootApplicationFactory {
    type Store = ();
    type Runtime = (
        control_worker::runtime::WorkerRuntime<control_privacy_crypto::PrivacyCrypto>,
        mb_control_plane::telemetry::TelemetryGuard,
    );

    async fn construct(
        self,
        database_url: SecretString,
        release_id: String,
        runtime: WorkerRuntimeInputs,
    ) -> Result<(Self::Store, Self::Runtime), WorkerConfigError> {
        let database_url = database_url.expose_for_construction();
        let (store, (config, privacy_crypto, trace), telemetry) = construct_after_preparation(
            || {
                let trace_context =
                    std::sync::Arc::new(mb_control_plane::telemetry::current_trace_context);
                let (config, privacy_inputs) =
                    control_worker::runtime_config::WorkerRuntimeConfig::from_startup_inputs(
                        runtime,
                        release_id,
                        trace_context.clone(),
                    )?;
                let privacy_crypto = prepare_privacy_crypto(privacy_inputs)?;
                let trace = control_worker::runtime::WorkerTraceHooks::new(
                    trace_context,
                    mb_control_plane::telemetry::attach_validated_durable_trace_parent,
                    mb_control_plane::integrations::deployment_driver::traced,
                );
                Ok((config, privacy_crypto, trace))
            },
            || {
                mb_control_plane::telemetry::init(self.service_name)
                    .map_err(|_| WorkerConfigError::Telemetry)
            },
            || async {
                control_persistence::Store::connect(&database_url)
                    .await
                    .map_err(|_| WorkerConfigError::DatabaseAdapter)
            },
        )
        .await?;
        Ok((
            (),
            (
                control_worker::runtime::WorkerRuntime::new(store, config, privacy_crypto, trace),
                telemetry,
            ),
        ))
    }
}

fn startup_failure(service: &'static str, error_class: &'static str) -> ExitCode {
    eprintln!(
        "{{\"level\":\"ERROR\",\"service\":\"{service}\",\"error_class\":\"{error_class}\",\"message\":\"process startup failed\"}}"
    );
    ExitCode::FAILURE
}

#[tokio::main]
async fn main() -> ExitCode {
    let Some(queue) = std::env::args().nth(1) else {
        return startup_failure("mb-control-worker", "queue_argument_missing");
    };
    let (service_name, process) = match queue.as_str() {
        "tenant-provisioning" => ("mb-worker-provisioning", "provisioning_worker"),
        "membership-provisioning" => ("mb-worker-membership", "membership_worker"),
        "invoice-capture" => ("mb-worker-invoice", "invoice_worker"),
        "inventory-capture" => ("mb-worker-inventory", "inventory_worker"),
        "email-delivery" => ("mb-worker-email", "email_worker"),
        "tenant-reconciliation" => ("mb-worker-reconciliation", "reconciliation_worker"),
        "tenant-lifecycle" => ("mb-worker-lifecycle", "lifecycle_worker"),
        "release-adoption" => ("mb-worker-release", "release_worker"),
        "privacy-operations" => ("mb-worker-privacy", "privacy_worker"),
        _ => return startup_failure("mb-control-worker", "queue_argument_invalid"),
    };
    if mb_control_plane::startup_config::validate_process(process).is_err() {
        return startup_failure(service_name, "startup_contract_invalid");
    }
    let startup_inputs = match WorkerStartupInputs::from_environment(&queue) {
        Ok(inputs) => inputs,
        Err(_) => return startup_failure(service_name, "configuration_invalid"),
    };
    let application = match WorkerApplication::from_startup_inputs(
        startup_inputs,
        RootApplicationFactory { service_name },
    )
    .await
    {
        Ok(application) => application,
        Err(WorkerConfigError::RuntimeAdapter) => {
            return startup_failure(service_name, "configuration_invalid");
        }
        Err(WorkerConfigError::Telemetry) => {
            return startup_failure(service_name, "telemetry_initialization_failed");
        }
        Err(error) => {
            tracing::error!(
                error_class = mb_control_plane::error_reporting::safe_error_class(&error),
                "worker database connection failed"
            );
            return ExitCode::FAILURE;
        }
    };
    let ((), (runtime, _telemetry), validated_queue) = application.into_parts();
    if let Err(error) = control_worker::runtime::run(&runtime, &validated_queue).await {
        let error = anyhow::Error::from(error);
        let (error_classes, error_chain_truncated) =
            mb_control_plane::error_reporting::safe_anyhow_chain(&error);
        tracing::error!(
            ?error_classes,
            error_chain_truncated,
            "worker stopped unexpectedly"
        );
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use control_privacy_crypto::PrivacyCryptoInputs;
    use control_runtime_secrets::SecretString;

    use super::*;

    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    #[tokio::test]
    async fn invalid_runtime_prevents_telemetry_and_database_effects() {
        let telemetry_calls = AtomicUsize::new(0);
        let database_calls = AtomicUsize::new(0);
        let result = construct_after_preparation(
            || Err::<(), _>(WorkerConfigError::RuntimeAdapter),
            || {
                telemetry_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
            || async {
                database_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
        )
        .await;

        assert!(matches!(result, Err(WorkerConfigError::RuntimeAdapter)));
        assert_eq!(telemetry_calls.load(Ordering::SeqCst), 0);
        assert_eq!(database_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn malformed_privacy_key_is_a_bounded_runtime_adapter_failure() {
        let result = prepare_privacy_crypto(Some(PrivacyCryptoInputs {
            lookup_key_id: "lookup-v1".into(),
            lookup_key: SecretString::new("not-a-key".into()),
            export_key_id: None,
            export_key: None,
            export_root: None,
            retained_export_keys_file: None,
        }));

        assert!(matches!(result, Err(WorkerConfigError::RuntimeAdapter)));
    }

    #[test]
    fn inaccessible_export_root_and_key_ring_are_runtime_adapter_failures() {
        let root = std::env::temp_dir().join(format!("worker-crypto-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let blocking_file = root.join("not-a-directory");
        std::fs::write(&blocking_file, b"blocked").unwrap();
        let missing_ring = root.join("missing-key-ring.json");

        assert!(matches!(
            prepare_privacy_crypto(Some(crypto_inputs(Some(blocking_file.clone()), None))),
            Err(WorkerConfigError::RuntimeAdapter)
        ));
        assert!(matches!(
            prepare_privacy_crypto(Some(crypto_inputs(Some(root.clone()), Some(missing_ring)))),
            Err(WorkerConfigError::RuntimeAdapter)
        ));

        std::fs::remove_file(blocking_file).unwrap();
        std::fs::remove_dir(root).unwrap();
    }

    fn crypto_inputs(
        export_root: Option<std::path::PathBuf>,
        retained_export_keys_file: Option<std::path::PathBuf>,
    ) -> PrivacyCryptoInputs {
        PrivacyCryptoInputs {
            lookup_key_id: "lookup-v1".into(),
            lookup_key: SecretString::new(KEY.into()),
            export_key_id: Some("export-v1".into()),
            export_key: Some(SecretString::new(KEY.into())),
            export_root,
            retained_export_keys_file,
        }
    }
}
