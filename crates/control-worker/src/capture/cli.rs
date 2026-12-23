use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use clap::{Args, Parser, Subcommand, ValueEnum};
use futures_util::{StreamExt as _, stream};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tracing_opentelemetry::OpenTelemetrySpanExt as _;
use uuid::Uuid;

use crate::capture::input::{
    InspectedInput, LogicalGroup, LogicalSource, MediaType, groups_for_file_mode,
    groups_for_page_mode, inspect_inputs_best_effort, inspect_manifest,
};
use control_domain::contracts::{
    INVOICE_JOB_SCHEMA_VERSION, InvoiceCapabilities, InvoiceJobFailureStage, InvoiceJobState,
    InvoiceJobStatusEnvelope, InvoiceJobTask,
};
use control_domain::extraction_client::{ExtractionBrokerClient, InvoiceJobClientError};

#[derive(Debug, Parser)]
#[command(
    name = "mb-invoice-extract",
    version,
    about = "Classify and extract business documents"
)]
pub struct Cli {
    #[arg(long, value_enum, default_value_t = LogFormat::Compact, global = true)]
    log_format: LogFormat,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    #[command(
        about = "Extract a deterministic business-document batch",
        long_about = "Classify and extract a deterministic business-document batch as typed JSON.\n\nProvider-backed work is billable and requires --yes. This operator CLI does not use a workshop identity or PostgreSQL usage reservations, and never writes to Odoo or Paperless."
    )]
    Extract(ExtractArgs),
}

#[derive(Debug, Args)]
struct ExtractArgs {
    /// PDF, PNG, JPEG, or EML inputs, or directories containing them.
    #[arg(value_name = "INPUT", required_unless_present_any = ["manifest", "sequence"])]
    inputs: Vec<PathBuf>,
    #[arg(long, value_name = "IMAGE", num_args = 1.., conflicts_with = "manifest")]
    sequence: Vec<PathBuf>,
    #[arg(long, conflicts_with = "inputs")]
    manifest: Option<PathBuf>,
    #[arg(long, value_enum, default_value_t = GroupMode::Auto)]
    group: GroupMode,
    #[arg(long, value_enum, default_value_t = OutputFormat::Json)]
    format: OutputFormat,
    #[arg(long)]
    output: Option<PathBuf>,
    #[arg(long)]
    pretty: bool,
    #[arg(long)]
    /// Emit privacy-safe live progress to stderr.
    progress: bool,
    #[arg(long)]
    recursive: bool,
    #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u8).range(1..=2))]
    max_pages: u8,
    #[arg(long)]
    /// Confirm submission of billable provider work.
    yes: bool,
    #[arg(long)]
    /// Inspect inputs and provider capabilities without submitting documents.
    dry_run: bool,
    #[arg(long)]
    strict: bool,
    #[arg(long)]
    fail_fast: bool,
    #[arg(long)]
    broker_url: Option<String>,
    #[arg(long, default_value_t = 120, value_parser = clap::value_parser!(u64).range(5..=900))]
    timeout_seconds: u64,
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u8).range(1..=16))]
    /// Maximum number of independent broker jobs in flight.
    concurrency: u8,
}

#[derive(Debug, Clone, Copy, ValueEnum, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum GroupMode {
    File,
    Page,
    Auto,
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
enum OutputFormat {
    Json,
    Jsonl,
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
enum LogFormat {
    Compact,
    Json,
}

#[derive(Debug, Serialize)]
struct RunMetadata {
    group_mode: &'static str,
    provider_policy: Vec<Value>,
    broker_instance_id: Option<String>,
}

#[derive(Debug, Serialize)]
struct AggregateOutput {
    schema_version: u32,
    run: RunMetadata,
    documents: Vec<InvoiceRecord>,
    errors: Vec<ErrorRecord>,
}

#[derive(Debug, Serialize)]
struct InvoiceRecord {
    id: String,
    sources: Vec<OutputSource>,
    grouping: GroupingOutput,
    document_type: String,
    document: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    invoice: Option<Value>,
    field_confidence: Value,
    requires_review: bool,
    extraction_origin: &'static str,
    provider: Option<Value>,
}

#[derive(Debug, Serialize)]
struct OutputSource {
    path: String,
    pages: Vec<usize>,
    sha256: String,
}

#[derive(Debug, Serialize)]
struct GroupingOutput {
    method: &'static str,
    confidence: Option<f64>,
    evidence: Vec<String>,
}

#[derive(Debug, Serialize)]
struct ErrorRecord {
    id: String,
    input: Option<String>,
    sources: Vec<OutputSource>,
    code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    stage: Option<String>,
    retryable: bool,
}

#[derive(Debug, Serialize)]
struct JsonlRecord<'a, T> {
    schema_version: u32,
    kind: &'static str,
    record: &'a T,
}

pub async fn main_entry() -> std::process::ExitCode {
    let cli = Cli::parse();
    let _telemetry = if cli.log_format == LogFormat::Json {
        tracing_subscriber::fmt().json().try_init().ok()
    } else {
        tracing_subscriber::fmt().compact().try_init().ok()
    };
    match run(cli).await {
        Ok(code) => code,
        Err(_) => {
            tracing::error!(
                error_class = "invoice_cli_failed",
                "invoice extraction failed"
            );
            eprintln!("mb-invoice-extract: command failed");
            std::process::ExitCode::from(1)
        }
    }
}

fn current_extraction_trace_context() -> Option<control_domain::extraction_client::TraceContext> {
    let mut carrier = HashMap::new();
    opentelemetry::global::get_text_map_propagator(|propagator| {
        propagator.inject_context(&tracing::Span::current().context(), &mut carrier);
    });
    let parent = carrier.get("traceparent")?;
    control_domain::extraction_client::TraceContext::try_new(
        parent,
        carrier.get("tracestate").map(String::as_str),
    )
    .ok()
}

#[tracing::instrument(
    skip_all,
    name = "invoice_cli_run",
    fields(
        run_id = tracing::field::Empty,
        grouping_mode = tracing::field::Empty,
        input_count = tracing::field::Empty,
        dry_run = tracing::field::Empty,
        strict = tracing::field::Empty
    )
)]
async fn run(cli: Cli) -> anyhow::Result<std::process::ExitCode> {
    let Command::Extract(args) = cli.command;
    let run_id = Uuid::new_v4();
    if !args.sequence.is_empty() && args.group != GroupMode::Auto {
        anyhow::bail!("--sequence requires --group auto");
    }
    let run_group_mode = if args.manifest.is_some() {
        "manifest"
    } else {
        match args.group {
            GroupMode::File => "file",
            GroupMode::Page => "page",
            GroupMode::Auto => "auto",
        }
    };
    tracing::Span::current().record("run_id", tracing::field::display(run_id));
    tracing::Span::current().record("grouping_mode", run_group_mode);
    tracing::Span::current().record("dry_run", args.dry_run);
    tracing::Span::current().record("strict", args.strict);
    let (inputs, groups, effective_mode, inspection_failures) = if let Some(manifest) =
        &args.manifest
    {
        let (inputs, groups) = inspect_manifest(manifest, usize::from(args.max_pages))?;
        (inputs, groups, GroupMode::File, Vec::new())
    } else {
        let (mut inputs, mut failures) = inspect_inputs_best_effort(&args.inputs, args.recursive)?;
        if !args.sequence.is_empty() {
            let (mut explicit, sequence_failures) =
                inspect_inputs_best_effort(&args.sequence, false)?;
            failures.extend(sequence_failures);
            if explicit
                .iter()
                .any(|input| !matches!(input.media, MediaType::Png | MediaType::Jpeg))
            {
                anyhow::bail!("--sequence accepts image files only");
            }
            let first_ordinal = inputs.len();
            for (offset, input) in explicit.iter_mut().enumerate() {
                input.sequence = "explicit-sequence".into();
                input.ordinal = first_ordinal + offset;
            }
            inputs.extend(explicit);
        }
        let groups = match args.group {
            GroupMode::File => groups_for_file_mode(&inputs),
            GroupMode::Page => groups_for_page_mode(&inputs),
            GroupMode::Auto => Vec::new(),
        };
        (inputs, groups, args.group, failures)
    };
    if inputs.is_empty() && inspection_failures.is_empty() {
        anyhow::bail!("no supported input files were found");
    }
    tracing::Span::current().record("input_count", inputs.len());
    if args.progress {
        eprintln!(
            "mb-invoice-extract: inspected {} usable input(s); skipped {} invalid input(s)",
            inputs.len(),
            inspection_failures.len()
        );
    }
    for input in &inputs {
        let digest = input.sha256.get(..12).unwrap_or(&input.sha256);
        let size_class = match input.bytes.len() {
            0..=1_048_576 => "small",
            1_048_577..=8_388_608 => "medium",
            _ => "large",
        };
        let span = tracing::info_span!(
            "invoice_input",
            input_ordinal = input.ordinal,
            media_class = ?input.media,
            page_count = input.page_count,
            byte_size_class = size_class,
            digest_correlation = digest
        );
        tracing::debug!(parent: &span, "invoice input inspected");
    }

    let mut invoices = Vec::new();
    let mut pending = Vec::new();
    for group in groups {
        if effective_mode == GroupMode::File
            && let Some(mut record) = structured_record(&group, &inputs)
        {
            record.grouping.method = run_group_mode;
            invoices.push(record);
        } else {
            pending.push(group);
        }
    }

    if args.dry_run {
        let page_count: usize = if effective_mode == GroupMode::Auto {
            inputs.iter().map(|input| input.page_count).sum()
        } else {
            pending
                .iter()
                .flat_map(|group| &group.sources)
                .map(|source| source.pages.len())
                .sum()
        };
        let (broker, provider_policy, fallback_multiplier) = if page_count == 0 {
            (Value::Null, Vec::<Value>::new(), 1_usize)
        } else {
            let endpoint = match args.broker_url.clone() {
                Some(value) => value,
                None => control_domain::runtime_secrets::required_configuration(
                    "CONTROL_EXTRACTION_BROKER_URL",
                )
                .map_err(anyhow::Error::msg)?,
            };
            let token =
                control_domain::runtime_secrets::required("CONTROL_INVOICE_CLI_BROKER_TOKEN")
                    .map_err(anyhow::Error::msg)?;
            let client = ExtractionBrokerClient::try_from_parts(
                control_domain::http_client::extraction_broker_service_client()
                    .map_err(anyhow::Error::msg)?,
                &endpoint,
                &token,
                Duration::from_secs(args.timeout_seconds),
                Arc::new(current_extraction_trace_context),
            )?;
            let capabilities = client
                .invoice_capabilities()
                .await
                .map_err(|error| anyhow::anyhow!("broker preflight failed: {error}"))?;
            validate_capabilities(&capabilities)?;
            let providers = capabilities
                .providers
                .iter()
                .map(|provider| json!({"provider":provider.id,"model":provider.model}))
                .collect::<Vec<_>>();
            (
                json!({"instance_id":capabilities.broker_instance_id}),
                providers,
                capabilities.providers.len().max(1),
            )
        };
        let base_pages = if effective_mode == GroupMode::Auto {
            page_count.saturating_mul(2)
        } else {
            page_count
        };
        let estimate = json!({
            "schema_version": 1,
            "dry_run": true,
            "file_count": inputs.len(),
            "logical_group_count": if effective_mode == GroupMode::Auto {
                page_count + invoices.len()
            } else {
                pending.len() + invoices.len()
            },
            "provider_page_upper_bound": base_pages.saturating_mul(fallback_multiplier),
            "local_structured_count": invoices.len(),
            "invalid_input_count": inspection_failures.len(),
            "provider_policy": provider_policy,
            "broker": broker,
        });
        if args.progress {
            eprintln!(
                "mb-invoice-extract: dry run planned {} logical group(s), up to {} provider page(s)",
                estimate["logical_group_count"], estimate["provider_page_upper_bound"]
            );
        }
        write_value(&estimate, args.format, args.pretty, args.output.as_deref())?;
        return Ok(std::process::ExitCode::SUCCESS);
    }

    let mut errors = inspection_failures
        .into_iter()
        .enumerate()
        .map(|(index, failure)| ErrorRecord {
            id: format!("invalid-input-{:04}", index + 1),
            input: Some(display_path(&failure.path)),
            sources: Vec::new(),
            code: failure.code.into(),
            stage: None,
            retryable: false,
        })
        .collect::<Vec<_>>();
    let mut broker_instance_id = None;
    let mut provider_policy_metadata = Vec::new();
    if !pending.is_empty() || (effective_mode == GroupMode::Auto && !inputs.is_empty()) {
        if !args.yes {
            anyhow::bail!("metered extraction requires --yes; use --dry-run to estimate usage");
        }
        let endpoint = match args.broker_url.clone() {
            Some(value) => value,
            None => control_domain::runtime_secrets::required_configuration(
                "CONTROL_EXTRACTION_BROKER_URL",
            )
            .map_err(anyhow::Error::msg)?,
        };
        let token = control_domain::runtime_secrets::required("CONTROL_INVOICE_CLI_BROKER_TOKEN")
            .map_err(anyhow::Error::msg)?;
        let timeout = Duration::from_secs(args.timeout_seconds);
        let client = ExtractionBrokerClient::try_from_parts(
            control_domain::http_client::extraction_broker_service_client()
                .map_err(anyhow::Error::msg)?,
            &endpoint,
            &token,
            timeout,
            Arc::new(current_extraction_trace_context),
        )?;
        let capabilities = client
            .invoice_capabilities()
            .await
            .map_err(|error| anyhow::anyhow!("broker preflight failed: {error}"))?;
        validate_capabilities(&capabilities)?;
        broker_instance_id = Some(capabilities.broker_instance_id.clone());
        provider_policy_metadata = capabilities
            .providers
            .iter()
            .map(|provider| json!({"provider":provider.id,"model":provider.model}))
            .collect();
        let provider_policy = capabilities
            .providers
            .iter()
            .filter(|provider| effective_mode != GroupMode::Auto || provider.page_probe)
            .map(|provider| provider.id.clone())
            .collect::<Vec<_>>();
        if provider_policy.is_empty() {
            anyhow::bail!("no configured provider supports the requested grouping capabilities");
        }
        if effective_mode == GroupMode::Auto {
            if args.progress {
                eprintln!("mb-invoice-extract: starting automatic page probes");
            }
            let (auto_invoices, auto_errors) = execute_auto(
                &client,
                &capabilities,
                &inputs,
                &provider_policy,
                run_id,
                timeout,
                args.fail_fast,
                args.concurrency,
                args.max_pages,
                args.progress,
            )
            .await;
            invoices.extend(auto_invoices);
            errors.extend(auto_errors);
        } else {
            if args.fail_fast {
                let total = pending.len();
                let mut completed = 0_usize;
                for group in pending {
                    match execute_group(
                        &client,
                        &capabilities,
                        &inputs,
                        &group,
                        &provider_policy,
                        run_id,
                        timeout,
                    )
                    .await
                    {
                        Ok(mut record) => {
                            record.grouping.method = run_group_mode;
                            invoices.push(record);
                            completed += 1;
                            report_progress(args.progress, completed, total, None);
                        }
                        Err(error) => {
                            let code = progress_error(&error);
                            errors.push(error_record(&group, &inputs, &error));
                            completed += 1;
                            report_progress(args.progress, completed, total, Some(&code));
                            break;
                        }
                    }
                }
                ensure_complete_coverage(&inputs, &invoices, &mut errors)?;
                pending = Vec::new();
            }
            let total = pending.len();
            if args.progress && total > 0 {
                eprintln!(
                    "mb-invoice-extract: submitting {total} page group(s) with concurrency {}",
                    args.concurrency
                );
            }
            let completed = AtomicUsize::new(0);
            let show_progress = args.progress;
            let outcomes = stream::iter(pending.into_iter().map(|group| {
                let client = &client;
                let capabilities = &capabilities;
                let inputs = &inputs;
                let provider_policy = &provider_policy;
                let completed = &completed;
                async move {
                    let outcome = execute_group(
                        client,
                        capabilities,
                        inputs,
                        &group,
                        provider_policy,
                        run_id,
                        timeout,
                    )
                    .await;
                    let position = completed.fetch_add(1, Ordering::Relaxed) + 1;
                    let error_code = outcome.as_ref().err().map(progress_error);
                    report_progress(show_progress, position, total, error_code.as_deref());
                    (group, outcome)
                }
            }))
            .buffered(usize::from(args.concurrency))
            .collect::<Vec<_>>()
            .await;
            for (group, outcome) in outcomes {
                match outcome {
                    Ok(mut record) => {
                        record.grouping.method = run_group_mode;
                        invoices.push(record);
                    }
                    Err(error) => {
                        errors.push(error_record(&group, &inputs, &error));
                    }
                }
            }
        }
    }

    ensure_complete_coverage(&inputs, &invoices, &mut errors)?;
    invoices.sort_by(|left, right| left.id.cmp(&right.id));
    errors.sort_by(|left, right| left.id.cmp(&right.id));
    let requires_review = invoices.iter().any(|invoice| invoice.requires_review);
    let output = AggregateOutput {
        schema_version: 2,
        run: RunMetadata {
            group_mode: run_group_mode,
            provider_policy: provider_policy_metadata,
            broker_instance_id,
        },
        documents: invoices,
        errors,
    };
    if args.progress {
        eprintln!(
            "mb-invoice-extract: finished with {} document(s) and {} error(s)",
            output.documents.len(),
            output.errors.len()
        );
    }
    write_aggregate(&output, args.format, args.pretty, args.output.as_deref())?;
    if args.strict && (!output.errors.is_empty() || requires_review) {
        Ok(std::process::ExitCode::from(2))
    } else {
        Ok(std::process::ExitCode::SUCCESS)
    }
}

fn report_progress(enabled: bool, completed: usize, total: usize, error_code: Option<&str>) {
    if !enabled {
        return;
    }
    match error_code {
        Some(code) => eprintln!("mb-invoice-extract: [{completed}/{total}] failed ({code})"),
        None => eprintln!("mb-invoice-extract: [{completed}/{total}] extracted"),
    }
}

fn ensure_complete_coverage(
    inputs: &[InspectedInput],
    invoices: &[InvoiceRecord],
    errors: &mut Vec<ErrorRecord>,
) -> anyhow::Result<()> {
    let mut covered = std::collections::BTreeSet::<(String, usize)>::new();
    for source in invoices
        .iter()
        .flat_map(|record| &record.sources)
        .chain(errors.iter().flat_map(|record| &record.sources))
    {
        for page in &source.pages {
            if !covered.insert((source.path.clone(), *page)) {
                anyhow::bail!("internal page-coverage contract violation: duplicate page");
            }
        }
    }
    for input in inputs {
        let path = display_path(&input.path);
        for page in 1..=input.page_count {
            if covered.insert((path.clone(), page)) {
                errors.push(ErrorRecord {
                    id: format!("unprocessed-{}-{page}", input.ordinal + 1),
                    input: None,
                    sources: vec![OutputSource {
                        path: path.clone(),
                        pages: vec![page],
                        sha256: input.sha256.clone(),
                    }],
                    code: "not_processed".into(),
                    stage: None,
                    retryable: false,
                });
            }
        }
    }
    Ok(())
}

fn structured_record(group: &LogicalGroup, inputs: &[InspectedInput]) -> Option<InvoiceRecord> {
    let source = group.sources.first()?;
    let input = inputs.get(source.input_index)?;
    if input.media != MediaType::Pdf || source.pages.len() != input.page_count {
        return None;
    }
    let invoice = crate::capture::invoice::structured_invoice(&input.bytes)?;
    let field_confidence = json!({});
    let requires_review = control_domain::invoice::requires_review(&invoice, &field_confidence);
    Some(InvoiceRecord {
        id: group.id.clone(),
        sources: output_sources(group, inputs),
        grouping: GroupingOutput {
            method: "file",
            confidence: None,
            evidence: vec!["structured_invoice".into()],
        },
        document_type: "invoice".into(),
        document: invoice_document(&invoice, requires_review),
        invoice: Some(invoice),
        field_confidence,
        requires_review,
        extraction_origin: "structured",
        provider: None,
    })
}

fn invoice_document(invoice: &Value, requires_review: bool) -> Value {
    json!({
        "document_type": "invoice",
        "title": null,
        "language": null,
        "references": [],
        "parties": [],
        "dates": [],
        "payload": {"type": "invoice", "data": invoice},
        "requires_review": requires_review
    })
}

struct ProbedPage {
    group: LogicalGroup,
    probe: crate::capture::invoice::InvoicePageProbe,
    candidate_invoice: Option<Value>,
    field_confidence: Value,
    requires_review: bool,
    provider: Option<Value>,
}

enum ProbeFailure {
    Materialization,
    Job(InvoiceJobClientError),
}

#[allow(clippy::too_many_arguments)]
async fn execute_auto(
    client: &ExtractionBrokerClient,
    capabilities: &InvoiceCapabilities,
    inputs: &[InspectedInput],
    provider_policy: &[String],
    run_id: Uuid,
    timeout: Duration,
    fail_fast: bool,
    concurrency: u8,
    max_pages: u8,
    progress: bool,
) -> (Vec<InvoiceRecord>, Vec<ErrorRecord>) {
    let mut invoices = Vec::new();
    let mut errors = Vec::new();
    let mut next_id = 1_usize;
    let sequences = automatic_sequences(inputs);
    let probe_total = sequences
        .iter()
        .filter(|sequence| {
            !matches!(
                sequence.as_slice(),
                [(input_index, 1)] if inputs[*input_index].media == MediaType::Eml
            )
        })
        .map(Vec::len)
        .sum::<usize>();
    let mut probe_completed = 0_usize;
    for sequence in sequences {
        if let [(input_index, 1)] = sequence.as_slice()
            && inputs[*input_index].media == MediaType::Eml
        {
            let group = LogicalGroup {
                id: format!("document-{next_id:04}"),
                sources: vec![LogicalSource {
                    input_index: *input_index,
                    pages: vec![1],
                }],
            };
            next_id += 1;
            match execute_group(
                client,
                capabilities,
                inputs,
                &group,
                provider_policy,
                run_id,
                timeout,
            )
            .await
            {
                Ok(mut record) => {
                    record.grouping.method = "auto";
                    record.grouping.confidence = Some(1.0);
                    record.grouping.evidence = vec!["email_container_boundary".into()];
                    invoices.push(record);
                }
                Err(error) => errors.push(error_record(&group, inputs, &error)),
            }
            continue;
        }
        let mut segment = Vec::new();
        let probe_concurrency = if fail_fast {
            1
        } else {
            usize::from(concurrency)
        };
        let work = stream::iter(sequence.into_iter().map(|(input_index, page)| async move {
            let page_group = LogicalGroup {
                id: format!("probe-{input_index}-{page}"),
                sources: vec![LogicalSource {
                    input_index,
                    pages: vec![page],
                }],
            };
            let outcome = match prepare_group(&page_group, inputs, false) {
                Ok(prepared) => {
                    let key = job_key(
                        run_id,
                        &page_group,
                        &prepared.sha256,
                        InvoiceJobTask::PageProbe,
                        provider_policy,
                    );
                    execute_prepared_job(
                        client,
                        capabilities,
                        &key,
                        InvoiceJobTask::PageProbe,
                        &prepared,
                        provider_policy,
                        timeout,
                    )
                    .await
                    .and_then(|result| parse_probe_result(result, &page_group, inputs))
                    .map_err(ProbeFailure::Job)
                }
                Err(_) => Err(ProbeFailure::Materialization),
            };
            (page_group, outcome)
        }))
        .buffered(probe_concurrency);
        futures_util::pin_mut!(work);
        while let Some((page_group, outcome)) = work.next().await {
            probe_completed += 1;
            if progress {
                eprintln!(
                    "mb-invoice-extract: page probe [{probe_completed}/{probe_total}] {}",
                    if outcome.is_ok() {
                        "classified"
                    } else {
                        "failed"
                    }
                );
            }
            match outcome {
                Ok(probe) => segment.push(probe),
                Err(failure) => {
                    flush_probe_segment(
                        &mut segment,
                        &mut invoices,
                        &mut errors,
                        &mut next_id,
                        client,
                        capabilities,
                        inputs,
                        provider_policy,
                        run_id,
                        timeout,
                        max_pages,
                    )
                    .await;
                    errors.push(match failure {
                        ProbeFailure::Materialization => ErrorRecord {
                            id: format!("invoice-{next_id:04}"),
                            input: None,
                            sources: output_sources(&page_group, inputs),
                            code: "input_materialization_failed".into(),
                            stage: None,
                            retryable: false,
                        },
                        ProbeFailure::Job(error) => error_record(&page_group, inputs, &error),
                    });
                    next_id += 1;
                    if fail_fast {
                        return (invoices, errors);
                    }
                }
            }
        }
        flush_probe_segment(
            &mut segment,
            &mut invoices,
            &mut errors,
            &mut next_id,
            client,
            capabilities,
            inputs,
            provider_policy,
            run_id,
            timeout,
            max_pages,
        )
        .await;
    }
    (invoices, errors)
}

#[allow(clippy::too_many_arguments)]
async fn flush_probe_segment(
    segment: &mut Vec<ProbedPage>,
    invoices: &mut Vec<InvoiceRecord>,
    errors: &mut Vec<ErrorRecord>,
    next_id: &mut usize,
    client: &ExtractionBrokerClient,
    capabilities: &InvoiceCapabilities,
    inputs: &[InspectedInput],
    provider_policy: &[String],
    run_id: Uuid,
    timeout: Duration,
    max_pages: u8,
) {
    if segment.is_empty() {
        return;
    }
    let probes = segment
        .iter()
        .map(|page| page.probe.clone())
        .collect::<Vec<_>>();
    let decisions = if max_pages == 1 {
        probes
            .iter()
            .enumerate()
            .map(|(start, _)| crate::capture::invoice::GroupingDecision {
                start,
                page_count: 1,
                score: 0,
                confidence: 1.0,
                evidence: Vec::new(),
                requires_review: false,
            })
            .collect()
    } else {
        crate::capture::invoice::optimize_groups(&probes)
    };
    for decision in decisions {
        let id = format!("invoice-{:04}", *next_id);
        *next_id += 1;
        let selected = &segment[decision.start..decision.start + usize::from(decision.page_count)];
        if decision.page_count == 1 && selected[0].candidate_invoice.is_some() {
            let page = &selected[0];
            invoices.push(InvoiceRecord {
                id,
                sources: output_sources(&page.group, inputs),
                grouping: GroupingOutput {
                    method: "auto",
                    confidence: Some(decision.confidence),
                    evidence: decision
                        .evidence
                        .iter()
                        .map(|evidence| snake_case_evidence(*evidence))
                        .collect(),
                },
                document_type: "invoice".into(),
                document: invoice_document(
                    page.candidate_invoice.as_ref().unwrap_or(&Value::Null),
                    page.requires_review || decision.requires_review,
                ),
                invoice: page.candidate_invoice.clone(),
                field_confidence: page.field_confidence.clone(),
                requires_review: page.requires_review || decision.requires_review,
                extraction_origin: "provider",
                provider: page.provider.clone(),
            });
            continue;
        }
        let group = combine_pages(&id, selected);
        match execute_group(
            client,
            capabilities,
            inputs,
            &group,
            provider_policy,
            run_id,
            timeout,
        )
        .await
        {
            Ok(mut record) => {
                record.grouping = GroupingOutput {
                    method: "auto",
                    confidence: Some(decision.confidence),
                    evidence: decision
                        .evidence
                        .iter()
                        .map(|evidence| snake_case_evidence(*evidence))
                        .collect(),
                };
                record.requires_review |= decision.requires_review;
                invoices.push(record);
            }
            Err(error) => errors.push(error_record(&group, inputs, &error)),
        }
    }
    segment.clear();
}

fn automatic_sequences(inputs: &[InspectedInput]) -> Vec<Vec<(usize, usize)>> {
    let mut sequences = Vec::<Vec<(usize, usize)>>::new();
    let mut image_sequence_indexes = std::collections::BTreeMap::<&str, usize>::new();
    for (input_index, input) in inputs.iter().enumerate() {
        if matches!(input.media, MediaType::Pdf | MediaType::Eml) {
            sequences.push(
                (1..=input.page_count)
                    .map(|page| (input_index, page))
                    .collect(),
            );
        } else if let Some(sequence_index) = image_sequence_indexes.get(input.sequence.as_str()) {
            sequences[*sequence_index].push((input_index, 1));
        } else {
            let sequence_index = sequences.len();
            image_sequence_indexes.insert(input.sequence.as_str(), sequence_index);
            sequences.push(vec![(input_index, 1)]);
        }
    }
    sequences
}

fn combine_pages(id: &str, pages: &[ProbedPage]) -> LogicalGroup {
    let mut sources = Vec::<LogicalSource>::new();
    for page in pages {
        let source = &page.group.sources[0];
        if let Some(previous) = sources
            .last_mut()
            .filter(|previous| previous.input_index == source.input_index)
        {
            previous.pages.extend_from_slice(&source.pages);
        } else {
            sources.push(source.clone());
        }
    }
    LogicalGroup {
        id: id.into(),
        sources,
    }
}

fn parse_probe_result(
    result: Value,
    group: &LogicalGroup,
    inputs: &[InspectedInput],
) -> Result<ProbedPage, InvoiceJobClientError> {
    if result.get("kind").and_then(Value::as_str) == Some("document_page_probe") {
        let payload = result
            .get("result")
            .ok_or(InvoiceJobClientError::Contract)?;
        let document_probe: crate::capture::document::DocumentPageProbe = serde_json::from_value(
            payload
                .get("probe")
                .cloned()
                .ok_or(InvoiceJobClientError::Contract)?,
        )
        .map_err(|_| InvoiceJobClientError::Contract)?;
        let logical_source = &group.sources[0];
        let input = inputs
            .get(logical_source.input_index)
            .ok_or(InvoiceJobClientError::Contract)?;
        let page = crate::capture::invoice::PageNumber::new(
            u32::try_from(logical_source.pages[0]).map_err(|_| InvoiceJobClientError::Contract)?,
        )
        .map_err(|_| InvoiceJobClientError::Contract)?;
        let page_marker = match (document_probe.page_current, document_probe.page_total) {
            (Some(current), Some(total)) => {
                crate::capture::invoice::PageMarker::new(current, total)
            }
            _ => None,
        };
        return Ok(ProbedPage {
            group: group.clone(),
            probe: crate::capture::invoice::InvoicePageProbe {
                document_type: Some(document_probe.document_type),
                document_references: document_probe.references,
                supplier_name: document_probe.party_keys.first().cloned(),
                supplier_vat: None,
                invoice_number: None,
                invoice_date: None,
                due_date: None,
                currency: None,
                untaxed_amount: None,
                tax_amount: None,
                total_amount: None,
                provider_item_count: 0,
                field_confidence: Default::default(),
                page_marker,
                has_total_label: document_probe.ends_document,
                new_invoice_heading: document_probe.starts_document,
                source: crate::capture::invoice::PageIdentity {
                    source: display_path(&input.path),
                    page,
                },
                content_digest: input.sha256.clone(),
            },
            candidate_invoice: None,
            field_confidence: json!({}),
            requires_review: true,
            provider: payload.get("provider").cloned(),
        });
    }
    let result = provider_payload(&result, "page_probe")?;
    let candidate_invoice = result
        .get("candidate_invoice")
        .or_else(|| result.pointer("/candidate/invoice"))
        .cloned()
        .ok_or(InvoiceJobClientError::Contract)?;
    let field_confidence = result
        .get("field_confidence")
        .or_else(|| result.pointer("/candidate/field_confidence"))
        .cloned()
        .unwrap_or_else(|| json!({}));
    let requires_review = result
        .get("requires_review")
        .or_else(|| result.pointer("/candidate/requires_review"))
        .and_then(Value::as_bool)
        .unwrap_or_else(|| {
            control_domain::invoice::requires_review(&candidate_invoice, &field_confidence)
        });
    let provider = result
        .get("provider")
        .or_else(|| result.pointer("/candidate/provider"))
        .cloned();
    let raw_probe = result.get("probe").ok_or(InvoiceJobClientError::Contract)?;
    let probe = serde_json::from_value(raw_probe.clone())
        .or_else(|_| {
            legacy_probe(raw_probe, &group.sources[0], inputs, &field_confidence)
                .ok_or_else(|| serde_json::Error::io(std::io::Error::other("invalid probe")))
        })
        .map_err(|_| InvoiceJobClientError::Contract)?;
    Ok(ProbedPage {
        group: group.clone(),
        probe,
        candidate_invoice: Some(candidate_invoice),
        field_confidence,
        requires_review,
        provider,
    })
}

fn legacy_probe(
    value: &Value,
    source: &LogicalSource,
    inputs: &[InspectedInput],
    confidence: &Value,
) -> Option<crate::capture::invoice::InvoicePageProbe> {
    use rust_decimal::Decimal;
    let input = inputs.get(source.input_index)?;
    let text = |name: &str| value.get(name).and_then(Value::as_str).map(str::to_owned);
    let decimal = |name: &str| text(name).and_then(|value| value.parse::<Decimal>().ok());
    Some(crate::capture::invoice::InvoicePageProbe {
        document_type: Some(crate::capture::document::DocumentKind::Invoice),
        document_references: text("invoice_number")
            .map(|value| crate::capture::document::DocumentReference {
                kind: "invoice_number".into(),
                value,
            })
            .into_iter()
            .collect(),
        supplier_name: text("supplier_name"),
        supplier_vat: text("supplier_vat"),
        invoice_number: text("invoice_number"),
        invoice_date: text("invoice_date"),
        due_date: text("due_date"),
        currency: text("currency"),
        untaxed_amount: decimal("untaxed_amount"),
        tax_amount: decimal("tax_amount"),
        total_amount: decimal("total_amount"),
        provider_item_count: value.get("item_count").and_then(Value::as_u64).unwrap_or(0) as usize,
        field_confidence: serde_json::from_value(confidence.clone()).unwrap_or_default(),
        page_marker: None,
        has_total_label: false,
        new_invoice_heading: false,
        source: crate::capture::invoice::PageIdentity {
            source: display_path(&input.path),
            page: crate::capture::invoice::PageNumber::new(u32::try_from(source.pages[0]).ok()?)
                .ok()?,
        },
        content_digest: input.sha256.clone(),
    })
}

fn snake_case_evidence(evidence: crate::capture::invoice::GroupingEvidence) -> String {
    serde_json::to_value(evidence)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| "grouping_evidence".into())
}

#[tracing::instrument(
    skip_all,
    name = "invoice_group",
    fields(source_count = group.sources.len(), page_count = tracing::field::Empty)
)]
async fn execute_group(
    client: &ExtractionBrokerClient,
    capabilities: &InvoiceCapabilities,
    inputs: &[InspectedInput],
    group: &LogicalGroup,
    provider_policy: &[String],
    run_id: Uuid,
    timeout: Duration,
) -> Result<InvoiceRecord, InvoiceJobClientError> {
    let page_count = group
        .sources
        .iter()
        .map(|source| source.pages.len())
        .sum::<usize>();
    tracing::Span::current().record("page_count", page_count);
    let prepared =
        prepare_group(group, inputs, false).map_err(|_| InvoiceJobClientError::Contract)?;
    if prepared.bytes.len() as u64 > capabilities.limits.maximum_source_bytes {
        return Err(InvoiceJobClientError::Http(413));
    }
    let job_key = job_key(
        run_id,
        group,
        &prepared.sha256,
        InvoiceJobTask::Invoice,
        provider_policy,
    );
    let result = execute_prepared_job(
        client,
        capabilities,
        &job_key,
        InvoiceJobTask::Invoice,
        &prepared,
        provider_policy,
        timeout,
    )
    .await?;
    if result.get("kind").and_then(Value::as_str) == Some("document") {
        let result = result
            .get("result")
            .ok_or(InvoiceJobClientError::Contract)?;
        let document = result
            .get("document")
            .cloned()
            .ok_or(InvoiceJobClientError::Contract)?;
        let document_type = document
            .get("document_type")
            .and_then(Value::as_str)
            .ok_or(InvoiceJobClientError::Contract)?
            .to_owned();
        let requires_review = document
            .get("requires_review")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let invoice = document
            .get("payload")
            .filter(|payload| payload.get("type").and_then(Value::as_str) == Some("invoice"))
            .and_then(|payload| payload.get("data"))
            .cloned();
        let field_confidence = result
            .get("field_confidence")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let provider = result.get("provider").cloned();
        let _ = client.delete_invoice_job(&job_key).await;
        return Ok(InvoiceRecord {
            id: group.id.clone(),
            sources: output_sources(group, inputs),
            grouping: GroupingOutput {
                method: "explicit",
                confidence: None,
                evidence: Vec::new(),
            },
            document_type,
            document,
            invoice,
            field_confidence,
            requires_review,
            extraction_origin: "provider",
            provider,
        });
    }
    let result = provider_payload(&result, "invoice")?;
    let invoice = result
        .get("invoice")
        .cloned()
        .ok_or(InvoiceJobClientError::Contract)?;
    let field_confidence = result
        .get("field_confidence")
        .or_else(|| result.get("confidence"))
        .cloned()
        .unwrap_or_else(|| json!({}));
    let requires_review = result
        .get("requires_review")
        .and_then(Value::as_bool)
        .unwrap_or_else(|| control_domain::invoice::requires_review(&invoice, &field_confidence));
    let provider = result.get("provider").cloned().or_else(|| {
        let id = result
            .get("provider_id")
            .or_else(|| result.get("provider"))?;
        Some(json!({"id":id,"model":result.get("model")}))
    });
    let _ = client.delete_invoice_job(&job_key).await;
    Ok(InvoiceRecord {
        id: group.id.clone(),
        sources: output_sources(group, inputs),
        grouping: GroupingOutput {
            method: "explicit",
            confidence: None,
            evidence: Vec::new(),
        },
        document_type: "invoice".into(),
        document: invoice_document(&invoice, requires_review),
        invoice: Some(invoice),
        field_confidence,
        requires_review,
        extraction_origin: "provider",
        provider,
    })
}

fn provider_payload<'a>(
    value: &'a Value,
    expected_kind: &str,
) -> Result<&'a Value, InvoiceJobClientError> {
    if let Some(kind) = value.get("kind").and_then(Value::as_str) {
        if kind != expected_kind {
            return Err(InvoiceJobClientError::Contract);
        }
        value.get("result").ok_or(InvoiceJobClientError::Contract)
    } else {
        Ok(value)
    }
}

#[tracing::instrument(
    skip_all,
    name = "invoice_broker_job",
    fields(
        job_key,
        broker_instance_id = %capabilities.broker_instance_id,
        task = ?task,
        provider_policy = ?provider_policy,
        attempt = tracing::field::Empty,
        job_state = tracing::field::Empty
    )
)]
async fn execute_prepared_job(
    client: &ExtractionBrokerClient,
    capabilities: &InvoiceCapabilities,
    job_key: &str,
    task: InvoiceJobTask,
    prepared: &PreparedGroup,
    provider_policy: &[String],
    timeout: Duration,
) -> Result<Value, InvoiceJobClientError> {
    if prepared.bytes.len() as u64 > capabilities.limits.maximum_source_bytes {
        return Err(InvoiceJobClientError::Http(413));
    }
    let started = Instant::now();
    let mut admission_attempt = 0_u32;
    let status = loop {
        tracing::Span::current().record("attempt", admission_attempt + 1);
        let initial = client
            .create_invoice_job(
                job_key,
                &prepared.sha256,
                task,
                prepared.mimetype,
                &prepared.bytes,
                prepared.pages.as_deref(),
                provider_policy,
            )
            .await;
        let status = match initial {
            Ok(status) => status,
            Err(InvoiceJobClientError::UnknownOutcome | InvoiceJobClientError::Transport) => {
                client.invoice_job(job_key).await?
            }
            Err(error) => return Err(error),
        };
        if status.job_key != job_key {
            return Err(InvoiceJobClientError::Contract);
        }
        if is_retryable_admission(&status) && admission_attempt < 5 {
            admission_attempt += 1;
            let delay = status
                .retry_after_seconds
                .map(Duration::from_secs)
                .unwrap_or_else(|| Duration::from_secs(1_u64 << admission_attempt.min(5)))
                .min(Duration::from_secs(30));
            if started.elapsed().saturating_add(delay) >= timeout {
                return Err(InvoiceJobClientError::Http(429));
            }
            tokio::time::sleep(delay).await;
            continue;
        }
        break status;
    };
    tracing::Span::current().record("job_state", tracing::field::debug(status.state));
    let remaining = timeout.saturating_sub(started.elapsed());
    let completed = poll_job(client, status, &capabilities.broker_instance_id, remaining).await?;
    if completed.state != InvoiceJobState::Succeeded {
        return Err(terminal_job_error(&completed));
    }
    completed.result.ok_or(InvoiceJobClientError::Contract)
}

fn terminal_job_error(completed: &InvoiceJobStatusEnvelope) -> InvoiceJobClientError {
    if completed.state == InvoiceJobState::UnknownOutcome {
        return InvoiceJobClientError::UnknownOutcome;
    }
    match completed.error.as_ref() {
        Some(error) => InvoiceJobClientError::JobFailed {
            stage: error.stage,
            class: error.class.clone(),
            retryable: error.retryable,
        },
        None => InvoiceJobClientError::Contract,
    }
}

fn is_retryable_admission(status: &InvoiceJobStatusEnvelope) -> bool {
    status.state == InvoiceJobState::Failed
        && status.retryable
        && status.error.as_ref().is_some_and(|error| {
            matches!(
                error.class.as_str(),
                "queue_full" | "admission_busy" | "page_budget_exhausted"
            )
        })
}

async fn poll_job(
    client: &ExtractionBrokerClient,
    mut status: InvoiceJobStatusEnvelope,
    broker_instance_id: &str,
    timeout: Duration,
) -> Result<InvoiceJobStatusEnvelope, InvoiceJobClientError> {
    let started = Instant::now();
    let mut transport_failures = 0_u32;
    let expected_job_key = status.job_key.clone();
    loop {
        if status.broker_instance_id != broker_instance_id || status.job_key != expected_job_key {
            return Err(InvoiceJobClientError::UnknownOutcome);
        }
        if status.state.terminal() {
            return Ok(status);
        }
        if started.elapsed() >= timeout {
            return Err(InvoiceJobClientError::UnknownOutcome);
        }
        let delay = status
            .retry_after_seconds
            .map(Duration::from_secs)
            .unwrap_or(Duration::from_millis(500))
            .min(Duration::from_secs(30));
        tokio::time::sleep(delay).await;
        match client.invoice_job(&status.job_key).await {
            Ok(next) => {
                status = next;
                transport_failures = 0;
            }
            Err(InvoiceJobClientError::Transport) if transport_failures < 5 => {
                transport_failures += 1;
                let backoff = Duration::from_millis(
                    250_u64.saturating_mul(1_u64 << transport_failures.min(5)),
                )
                .min(Duration::from_secs(8));
                if started.elapsed().saturating_add(backoff) >= timeout {
                    return Err(InvoiceJobClientError::UnknownOutcome);
                }
                tokio::time::sleep(backoff).await;
            }
            Err(InvoiceJobClientError::Transport) => {
                return Err(InvoiceJobClientError::UnknownOutcome);
            }
            Err(error) => return Err(error),
        }
    }
}

struct PreparedGroup {
    bytes: Vec<u8>,
    sha256: String,
    mimetype: &'static str,
    pages: Option<Vec<u32>>,
}

fn prepare_group(
    group: &LogicalGroup,
    inputs: &[InspectedInput],
    native_pdf_selection: bool,
) -> Result<PreparedGroup, anyhow::Error> {
    if group.sources.len() == 1 {
        let source = &group.sources[0];
        let input = inputs
            .get(source.input_index)
            .ok_or_else(|| anyhow::anyhow!("invalid source index"))?;
        let is_partial_pdf =
            input.media == MediaType::Pdf && source.pages.len() != input.page_count;
        let bytes = if is_partial_pdf && !native_pdf_selection {
            crate::capture::pdf::select_pdf_pages(&input.bytes, &source.pages)?
        } else {
            input.bytes.clone()
        };
        let sha256 = if bytes == input.bytes {
            input.sha256.clone()
        } else {
            format!("{:x}", Sha256::digest(&bytes))
        };
        return Ok(PreparedGroup {
            bytes,
            sha256,
            mimetype: input.media.mime(),
            pages: if is_partial_pdf && native_pdf_selection {
                Some(
                    source
                        .pages
                        .iter()
                        .map(|page| u32::try_from(*page))
                        .collect::<Result<Vec<_>, _>>()?,
                )
            } else {
                None
            },
        });
    }
    let image_bytes = group
        .sources
        .iter()
        .map(|source| {
            inputs
                .get(source.input_index)
                .map(|input| input.bytes.as_slice())
                .ok_or_else(|| anyhow::anyhow!("invalid source index"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let bytes = crate::capture::pdf::images_to_pdf(&image_bytes)?;
    let sha256 = Sha256::digest(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Ok(PreparedGroup {
        bytes,
        sha256,
        mimetype: "application/pdf",
        pages: None,
    })
}

fn output_sources(group: &LogicalGroup, inputs: &[InspectedInput]) -> Vec<OutputSource> {
    group
        .sources
        .iter()
        .filter_map(|source| {
            inputs.get(source.input_index).map(|input| OutputSource {
                path: display_path(&input.path),
                pages: source.pages.clone(),
                sha256: input.sha256.clone(),
            })
        })
        .collect()
}

fn display_path(path: &Path) -> String {
    std::env::current_dir()
        .ok()
        .and_then(|directory| path.strip_prefix(directory).ok().map(Path::to_owned))
        .unwrap_or_else(|| path.to_owned())
        .to_string_lossy()
        .into_owned()
}

fn job_key(
    run_id: Uuid,
    group: &LogicalGroup,
    digest: &str,
    task: InvoiceJobTask,
    provider_policy: &[String],
) -> String {
    let mut hash = Sha256::new();
    hash.update(run_id.as_bytes());
    hash.update(digest.as_bytes());
    for source in &group.sources {
        hash.update(source.input_index.to_be_bytes());
        for page in &source.pages {
            hash.update(page.to_be_bytes());
        }
    }
    for provider in provider_policy {
        hash.update(provider.as_bytes());
        hash.update([0]);
    }
    hash.update(match task {
        InvoiceJobTask::Invoice => b"invoice".as_slice(),
        InvoiceJobTask::PageProbe => b"page_probe".as_slice(),
    });
    format!("cli-{:x}", hash.finalize())
}

fn validate_capabilities(capabilities: &InvoiceCapabilities) -> anyhow::Result<()> {
    if capabilities.schema_version != INVOICE_JOB_SCHEMA_VERSION
        || capabilities.broker_instance_id.is_empty()
        || capabilities.providers.is_empty()
        || capabilities.limits.maximum_source_bytes == 0
        || capabilities.limits.maximum_source_bytes > crate::capture::input::MAX_SOURCE_BYTES
        || capabilities.limits.maximum_selected_pages == 0
        || capabilities.limits.maximum_selected_pages > 100
        || usize::try_from(capabilities.limits.maximum_provider_policy)
            .map_or(true, |maximum| maximum < capabilities.providers.len())
    {
        anyhow::bail!("broker returned unsupported invoice capabilities");
    }
    let mut provider_ids = std::collections::BTreeSet::new();
    for provider in &capabilities.providers {
        if crate::capture::invoice::InvoiceProviderId::new(provider.id.clone()).is_err()
            || !provider_ids.insert(provider.id.as_str())
            || provider.model.is_empty()
            || provider.version.is_empty()
            || provider.maximum_source_bytes == 0
            || provider.maximum_source_bytes > capabilities.limits.maximum_source_bytes
            || provider.maximum_pages == 0
            || usize::try_from(provider.maximum_pages).map_or(true, |maximum| {
                maximum > crate::capture::input::MAX_BATCH_PAGES
            })
            || provider.supported_media.is_empty()
            || provider.supported_media.iter().any(|media| {
                !matches!(
                    media.as_str(),
                    "application/pdf" | "image/png" | "image/jpeg" | "message/rfc822"
                )
            })
        {
            anyhow::bail!("broker returned unsupported invoice capabilities");
        }
    }
    Ok(())
}

fn safe_error_code(error: &InvoiceJobClientError) -> String {
    match error {
        InvoiceJobClientError::Transport => "broker_unavailable",
        InvoiceJobClientError::UnknownOutcome => "unknown_outcome",
        InvoiceJobClientError::Http(401 | 403) => "unauthorized",
        InvoiceJobClientError::Http(413) => "too_large",
        InvoiceJobClientError::Http(429) => "rate_limited",
        InvoiceJobClientError::Http(409) => "job_conflict",
        InvoiceJobClientError::Http(400) => "broker_bad_request",
        InvoiceJobClientError::Http(404) => "job_not_found",
        InvoiceJobClientError::Http(422) => "broker_unprocessable",
        InvoiceJobClientError::Http(500) => "broker_internal",
        InvoiceJobClientError::Http(502) => "broker_bad_gateway",
        InvoiceJobClientError::Http(_) => "broker_http_error",
        InvoiceJobClientError::JobFailed { class, .. } => match class.as_str() {
            "invalid_request"
            | "source_too_large"
            | "invalid_source"
            | "request_rejected"
            | "queue_full"
            | "admission_busy"
            | "page_budget_exhausted"
            | "broker_draining"
            | "provider_unavailable"
            | "broker_unavailable"
            | "job_conflict"
            | "job_not_found"
            | "rejected"
            | "unauthorized"
            | "rate_limited"
            | "upstream_unavailable"
            | "unknown_outcome"
            | "document_too_large"
            | "contract_drift"
            | "result_too_large"
            | "broker_shutdown" => class,
            _ => "broker_job_failed",
        },
        InvoiceJobClientError::Contract => "contract_drift",
    }
    .into()
}

fn safe_error_stage(error: &InvoiceJobClientError) -> Option<String> {
    match error {
        InvoiceJobClientError::JobFailed { stage, .. } => Some(
            match stage {
                InvoiceJobFailureStage::Admission => "admission",
                InvoiceJobFailureStage::Validation => "validation",
                InvoiceJobFailureStage::Provider => "provider",
                InvoiceJobFailureStage::Result => "result",
                InvoiceJobFailureStage::Lifecycle => "lifecycle",
            }
            .into(),
        ),
        InvoiceJobClientError::Http(_) => Some("broker_http".into()),
        _ => None,
    }
}

fn progress_error(error: &InvoiceJobClientError) -> String {
    let code = safe_error_code(error);
    safe_error_stage(error).map_or_else(|| code.clone(), |stage| format!("{stage}/{code}"))
}

fn error_record(
    group: &LogicalGroup,
    inputs: &[InspectedInput],
    error: &InvoiceJobClientError,
) -> ErrorRecord {
    ErrorRecord {
        id: group.id.clone(),
        input: None,
        sources: output_sources(group, inputs),
        code: safe_error_code(error),
        stage: safe_error_stage(error),
        retryable: match error {
            InvoiceJobClientError::JobFailed { retryable, .. } => *retryable,
            _ => matches!(
                error,
                InvoiceJobClientError::Transport | InvoiceJobClientError::Http(429 | 503)
            ),
        },
    }
}

fn write_aggregate(
    output: &AggregateOutput,
    format: OutputFormat,
    pretty: bool,
    path: Option<&Path>,
) -> anyhow::Result<()> {
    let bytes = match format {
        OutputFormat::Json if pretty => serde_json::to_vec_pretty(output)?,
        OutputFormat::Json => serde_json::to_vec(output)?,
        OutputFormat::Jsonl => {
            let mut bytes = Vec::new();
            for invoice in &output.documents {
                serde_json::to_writer(
                    &mut bytes,
                    &JsonlRecord {
                        schema_version: 2,
                        kind: "document",
                        record: invoice,
                    },
                )?;
                bytes.push(b'\n');
            }
            for error in &output.errors {
                serde_json::to_writer(
                    &mut bytes,
                    &JsonlRecord {
                        schema_version: 2,
                        kind: "error",
                        record: error,
                    },
                )?;
                bytes.push(b'\n');
            }
            bytes
        }
    };
    write_bytes(&bytes, path)
}

fn write_value(
    output: &Value,
    format: OutputFormat,
    pretty: bool,
    path: Option<&Path>,
) -> anyhow::Result<()> {
    let bytes = if format == OutputFormat::Json && pretty {
        serde_json::to_vec_pretty(output)?
    } else {
        let mut bytes = serde_json::to_vec(output)?;
        if format == OutputFormat::Jsonl {
            bytes.push(b'\n');
        }
        bytes
    };
    write_bytes(&bytes, path)
}

fn write_bytes(bytes: &[u8], path: Option<&Path>) -> anyhow::Result<()> {
    if let Some(path) = path {
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let name = path
            .file_name()
            .and_then(|value| value.to_str())
            .ok_or_else(|| anyhow::anyhow!("output path has no valid file name"))?;
        let temporary = parent.join(format!(".{name}.{}.tmp", Uuid::new_v4()));
        let mut guard = TemporaryOutput::new(temporary);
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&guard.path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&guard.path, path)?;
        guard.committed = true;
        Ok(())
    } else {
        use std::io::Write as _;
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(bytes)?;
        if !bytes.ends_with(b"\n") {
            stdout.write_all(b"\n")?;
        }
        stdout.flush()?;
        Ok(())
    }
}

struct TemporaryOutput {
    path: PathBuf,
    committed: bool,
}

impl TemporaryOutput {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            committed: false,
        }
    }
}

impl Drop for TemporaryOutput {
    fn drop(&mut self) {
        if !self.committed {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_broker_classes_remain_actionable() {
        let status = |class: &str| InvoiceJobStatusEnvelope {
            schema_version: 1,
            broker_instance_id: "instance-1".into(),
            job_key: "job-1".into(),
            state: InvoiceJobState::Failed,
            retryable: false,
            retry_after_seconds: None,
            error: Some(control_domain::contracts::InvoiceJobError {
                stage: InvoiceJobFailureStage::Provider,
                class: class.into(),
                retryable: false,
            }),
            result: None,
        };

        assert!(matches!(
            terminal_job_error(&status("contract_drift")),
            InvoiceJobClientError::JobFailed {
                stage: InvoiceJobFailureStage::Provider,
                class,
                retryable: false,
            } if class == "contract_drift"
        ));
        assert!(matches!(
            terminal_job_error(&status("result_too_large")),
            InvoiceJobClientError::JobFailed { class, .. } if class == "result_too_large"
        ));
        assert!(matches!(
            terminal_job_error(&status("unauthorized")),
            InvoiceJobClientError::JobFailed { class, .. } if class == "unauthorized"
        ));
    }

    #[test]
    fn broker_document_limit_may_exceed_per_job_page_selection_limit() {
        let capabilities = InvoiceCapabilities {
            schema_version: 1,
            broker_instance_id: "instance-1".into(),
            providers: vec![control_domain::contracts::InvoiceProviderCapability {
                id: "azure-document-intelligence".into(),
                model: "prebuilt-invoice".into(),
                version: "0.1.0".into(),
                supported_media: vec!["application/pdf".into()],
                maximum_source_bytes: crate::capture::input::MAX_SOURCE_BYTES,
                maximum_pages: crate::capture::input::MAX_BATCH_PAGES as u32,
                page_selection: true,
                page_probe: true,
                multi_page: true,
            }],
            limits: control_domain::contracts::InvoiceJobLimits {
                maximum_source_bytes: crate::capture::input::MAX_SOURCE_BYTES,
                maximum_selected_pages: 100,
                maximum_provider_policy: 1,
            },
        };

        validate_capabilities(&capabilities).unwrap();
    }

    #[test]
    fn job_keys_are_stable_but_task_scoped() {
        let run = Uuid::nil();
        let group = LogicalGroup {
            id: "invoice-1".into(),
            sources: vec![LogicalSource {
                input_index: 0,
                pages: vec![1],
            }],
        };
        assert_eq!(
            job_key(run, &group, "abc", InvoiceJobTask::Invoice, &["a".into()]),
            job_key(run, &group, "abc", InvoiceJobTask::Invoice, &["a".into()])
        );
        assert_ne!(
            job_key(run, &group, "abc", InvoiceJobTask::Invoice, &["a".into()]),
            job_key(run, &group, "abc", InvoiceJobTask::PageProbe, &["a".into()])
        );
        assert_ne!(
            job_key(run, &group, "abc", InvoiceJobTask::Invoice, &["a".into()]),
            job_key(run, &group, "abc", InvoiceJobTask::Invoice, &["b".into()])
        );
    }

    #[tokio::test]
    async fn structured_only_run_needs_no_broker_configuration() {
        let directory = std::env::temp_dir().join(format!("invoice-cli-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory).unwrap();
        let input = directory.join("factur-x.pdf");
        let output = directory.join("result.json");
        std::fs::write(&input, structured_pdf()).unwrap();
        let cli = Cli {
            log_format: LogFormat::Compact,
            command: Command::Extract(ExtractArgs {
                inputs: vec![input],
                sequence: Vec::new(),
                manifest: None,
                group: GroupMode::File,
                format: OutputFormat::Json,
                output: Some(output.clone()),
                pretty: false,
                progress: false,
                recursive: false,
                max_pages: 2,
                yes: false,
                dry_run: false,
                strict: false,
                fail_fast: false,
                broker_url: None,
                timeout_seconds: 120,
                concurrency: 1,
            }),
        };

        assert_eq!(run(cli).await.unwrap(), std::process::ExitCode::SUCCESS);
        let result: Value = serde_json::from_slice(&std::fs::read(output).unwrap()).unwrap();
        assert_eq!(result["documents"][0]["extraction_origin"], "structured");
        assert!(result["documents"][0]["provider"].is_null());
        assert!(result["run"]["broker_instance_id"].is_null());
        std::fs::remove_dir_all(directory).unwrap();
    }

    fn structured_pdf() -> Vec<u8> {
        use lopdf::{Document, Object, Stream, dictionary};
        let xml = br#"<rsm:CrossIndustryInvoice><rsm:ID>FX-1</rsm:ID><rsm:IssueDateTime>20260902</rsm:IssueDateTime><rsm:InvoiceCurrencyCode>EUR</rsm:InvoiceCurrencyCode><rsm:GrandTotalAmount>12.00</rsm:GrandTotalAmount></rsm:CrossIndustryInvoice>"#;
        let mut document = Document::with_version("1.7");
        let pages = document.new_object_id();
        let content = document.add_object(Stream::new(dictionary! {}, Vec::new()));
        let page = document.add_object(dictionary! {
            "Type" => "Page", "Parent" => pages,
            "MediaBox" => vec![0.into(), 0.into(), 10.into(), 10.into()],
            "Contents" => content,
        });
        document.objects.insert(
            pages,
            Object::Dictionary(dictionary! {
                "Type" => "Pages", "Kids" => vec![Object::Reference(page)], "Count" => 1,
            }),
        );
        document.add_object(Stream::new(
            dictionary! { "Type" => "EmbeddedFile" },
            xml.to_vec(),
        ));
        let catalog = document.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages });
        document.trailer.set("Root", catalog);
        let mut bytes = Vec::new();
        document.save_to(&mut bytes).unwrap();
        bytes
    }
}
