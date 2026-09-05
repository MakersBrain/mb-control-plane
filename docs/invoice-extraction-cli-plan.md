# Invoice extraction CLI plan

## Status

Implemented in the control-plane. This document remains the design and
qualification contract for the CLI, broker job API, and provider boundary.

## Objective

Add an operator-facing Rust CLI to `mb-control-plane` that reuses the existing
invoice extraction process and produces normalized JSON. The CLI must accept
batches containing PDFs, PNGs, JPEGs, or a mixture of those formats and support:

- one invoice per input file;
- one invoice per PDF page or image;
- invoices spanning two consecutive pages;
- PDFs containing several invoices with mixed one-page and two-page lengths;
- explicit operator-provided page grouping when automatic grouping is
  uncertain.

The CLI must reuse the existing provider-neutral invoice representation,
structured UBL/CII/Factur-X parsing, Azure Document Intelligence
`prebuilt-invoice` integration, confidence handling, and review rules. All
provider credentials must remain inside the document extraction broker rather
than being given to the CLI.

Azure Document Intelligence is the first invoice provider, not a permanent
special case in the CLI or broker contract. The design must allow later native
or LLM-backed invoice providers to be added as broker-side adapters without
changing CLI arguments, grouping logic, manifests, or normalized output.

## Non-goals

- Sending extracted invoices to Odoo or changing Paperless documents.
- Replacing the existing `invoice-capture` worker.
- Guaranteeing perfect automatic separation of arbitrary scanned documents.
- Including original document bytes in JSON output.

## Proposed executable and commands

Add a binary named `mb-invoice-extract`.

```console
mb-invoice-extract extract scans/ \
  --group auto \
  --format json \
  --output invoices.json \
  --yes
```

Examples:

```console
# Treat each file as one invoice.
mb-invoice-extract extract ./*.pdf --group file --yes

# Treat every PDF page and image as an independent invoice.
mb-invoice-extract extract batch.pdf ./*.jpg --group page --format jsonl --yes

# Detect adjacent one-page and two-page invoices.
mb-invoice-extract extract batch.pdf --group auto --max-pages 2 --yes

# Use deterministic, operator-provided grouping.
mb-invoice-extract extract --manifest invoice-groups.json --yes

# Validate and estimate provider usage without submitting documents.
mb-invoice-extract extract batch.pdf --group auto --dry-run
```

The CLI accepts repeated files and directories. Supported file extensions and
media types are PDF, PNG, JPEG, JPG, and EML. EML files are bounded first-class
inputs for a configured document-understanding provider. The broker parses
selected headers, bounded text/HTML bodies, and bounded PDF, PNG, or JPEG
attachments locally; it never loads remote content or submits an opaque EML
file to an upstream API. Azure invoice extraction does not accept EML.
Directory entries are processed in a stable order. Recursive traversal is
opt-in through `--recursive`.

## General document understanding

The optional `openai-document-understanding` provider uses the OpenAI Responses
API with `gpt-5.6-luna`. It classifies mixed business documents as invoice,
credit note, receipt, utility bill, quote, delivery order, purchase order,
contract, terms and conditions, statement, correspondence, or other. Results
use a discriminated, versioned payload: common references, parties, and dates
remain provider-neutral, while each document type has a closed type-specific
structure. Missing values remain absent and arbitrary model-generated keys are
rejected.

Page probes return the document type, printed reference pairs, party keys,
page-number markers, and start/end signals. Automatic grouping hard-splits
different document types or conflicting references and strongly joins adjacent
pages carrying the same typed reference. A singleton probe is followed by a
full extraction instead of treating the lightweight probe as final output.

Mixed-document runs configure:

- `DOCUMENT_EXTRACTION_PRIMARY=openai-document-understanding`;
- `DOCUMENT_EXTRACTION_FALLBACKS=azure-document-intelligence` when Azure is
  configured and invoice-only fallback is desired;
- `DOCUMENT_OPENAI_ENDPOINT=https://api.openai.com/v1/responses`;
- `DOCUMENT_OPENAI_MODEL=gpt-5.6-luna`;
- `DOCUMENT_OPENAI_PROJECT_ID` is the OpenAI project ID associated with the project service-account key;
- `DOCUMENT_OPENAI_KEY` as a runtime-secret reference.

The request disables storage, declares no tools, keeps document content out of
developer instructions, uses a strict JSON schema, and validates bounds again
after decoding. The provider credential remains broker-only.

JSON is written to stdout unless `--output` is specified. Progress and
diagnostics are written to stderr so stdout remains machine-readable.
Aggregate JSON schema version 2 writes successful records under `documents`.
Each record contains `document_type` and a discriminated `document.payload`;
invoice records also retain the legacy normalized `invoice` member during the
compatibility period.
`--progress` emits privacy-safe live counters and closed failure stages/classes
(for example, `provider/rate_limited` or `validation/invalid_source`) without
file names, invoice fields, upstream response text, or provider payloads.
`--pretty` controls only final JSON formatting and can be combined with
`--progress`. JSON error records preserve the same optional `stage` and safe
`code` so an operator can distinguish admission, validation, provider, result,
and broker-lifecycle failures.

## Configuration

When at least one logical group requires provider extraction, the CLI connects
to the existing private extraction broker and uses the same runtime-secret
conventions as other control-plane processes:

- `CONTROL_EXTRACTION_BROKER_URL` or an equivalent explicitly selected CLI
  option for the broker endpoint;
- a dedicated `CONTROL_INVOICE_CLI_BROKER_TOKEN` using the existing
  `@/run/secrets/...` indirection rules;
- a bounded request timeout;
- a default concurrency of one provider request.

`CONTROL_EXTRACTION_BROKER_URL` remains ordinary configuration. The dedicated
CLI token is intentionally different from the worker's
`CONTROL_EXTRACTION_BROKER_TOKEN`: it grants only invoice capability discovery,
job submission, job status, and job deletion. It cannot call metrics, inventory
vision, or product lookup.
The broker accepts both tokens through separate, explicitly scoped
authorization paths so the existing worker remains compatible.

The broker receives the matching secret as `BROKER_INVOICE_CLI_TOKEN`. Initial
broker configuration also includes explicit, startup-validated values for:

- `BROKER_INVOICE_PROVIDER_PRIMARY`;
- `BROKER_INVOICE_PROVIDER_FALLBACKS` as a bounded ordered list;
- `BROKER_INVOICE_JOB_MAX_COUNT` and `BROKER_INVOICE_JOB_TTL_SECONDS`;
- `BROKER_INVOICE_MAX_CONCURRENCY` and
  `BROKER_INVOICE_MIN_SUBMISSION_INTERVAL_MS`;
- `BROKER_INVOICE_PAGE_BUDGET` and `BROKER_INVOICE_PAGE_BUDGET_WINDOW_SECONDS`.

Defaults and bounds belong in the versioned configuration specification. An
unknown provider, duplicate fallback, unsupported capability combination, or
malformed bound stops broker startup. Each concrete future provider has
explicit endpoint, secret, and model configuration; do not implement dynamic
environment-variable lookup from an unvalidated provider name.

The CLI does not require PostgreSQL, a workshop identifier, Paperless, or Odoo.
Consequently, it does not participate in per-workshop usage reservations. This
must be made explicit in help text and documentation.

## Grouping modes

### File mode

`--group file` treats each PDF as one invoice and each image as one invoice.
The complete PDF is submitted unless it contains a locally detectable
structured UBL/CII/Factur-X invoice, in which case local parsing wins and no
metered provider is called.

This mode is appropriate when an upstream scanner already emits one file per
invoice.

### Page mode

`--group page` treats every PDF page and every image as an independent invoice.
Each selected PDF page is first materialized as a bounded, self-contained PDF
whose pages are renumbered from one. This keeps oversized source PDFs and
provider-specific page-number behavior outside the broker contract.

### Automatic mode

`--group auto` builds an ordered page sequence and selects non-overlapping
groups of one or two adjacent pages. The initial implementation defaults to a
maximum of two pages because that is the known requirement. `--max-pages` is
bounded and must not silently enable arbitrary document-length searches.

Automatic grouping has explicit sequence boundaries:

- the pages of one PDF form one sequence;
- the directly contained images of one top-level directory argument form one
  lexically ordered sequence;
- an individual image file argument forms a one-page sequence;
- separate top-level arguments never merge;
- `--sequence image-001.jpg image-002.jpg ...` explicitly forms one ordered
  image sequence when images supplied as individual arguments may belong to the
  same invoice.

Recursive directory traversal preserves each directory as a separate sequence;
it does not flatten a tree into one adjacency domain. Combining two images for
final analysis requires producing an in-memory two-page PDF.

### Manifest mode

`--manifest` provides exact grouping and is the deterministic fallback for
ambiguous batches.

```json
{
  "groups": [
    {
      "id": "invoice-001",
      "sources": [
        {"path": "batch.pdf", "pages": "1"}
      ]
    },
    {
      "id": "invoice-002",
      "sources": [
        {"path": "batch.pdf", "pages": "2-3"}
      ]
    },
    {
      "id": "invoice-003",
      "sources": [
        {"path": "scan-004.jpg"}
      ]
    }
  ]
}
```

Version one supports only logical groups that can be materialized without
provider-specific behavior. A group is either:

- one PDF source with one ascending, consecutive page range; or
- one or more image sources, in listed order, up to the configured page limit.

A group cannot mix PDFs and images, contain more than one PDF, or select
non-consecutive PDF pages. Multiple images are assembled into one bounded
in-memory PDF for submission. Manifest validation rejects those unsupported
combinations as well as duplicate page identities, overlapping groups,
unsupported media, missing files, descending ranges, and groups exceeding the
configured page limit. A page or image identity may occur in at most one group.

## Automatic grouping algorithm

Automatic grouping uses a conservative three-stage process.

### Stage 1: page probes

Analyze each page independently and retain a typed, provider-neutral
`ProviderPageProbeResult`. It contains a normalized single-page invoice
candidate and an `InvoicePageProbe` containing:

- supplier name;
- supplier VAT identifier;
- invoice number;
- invoice and due dates;
- currency and totals;
- the actual provider item count before normalization adds any fallback line;
- field confidence;
- bounded derived signals such as parsed page-number markers (`1/2` or
  `page 2 of 2`), whether a total label is present, and whether a new invoice
  heading is present;
- source file, page number, and content digest.

The provider adapter derives these signals from its native response before
normalization inserts defaults. In the same pass it normalizes the complete
single-page invoice, including line items, confidence, review status, and
provider metadata. The broker returns both typed values in the page-probe job
result, not the raw provider envelope or unrestricted OCR text. Evidence is
represented by a closed Rust enum serialized to stable snake-case codes. A new
provider must produce the same probe contract or declare that it lacks
automatic-grouping capability.

### Stage 2: adjacent-pair scoring

Score every eligible pair of adjacent pages. Strong merge evidence includes:

- identical invoice numbers;
- identical supplier VAT identifiers;
- compatible supplier names;
- explicit `1/2` followed by `2/2` page numbering;
- a first page with header fields but no final total followed by a page with
  totals or continued line items and no new invoice header.

Strong split evidence includes:

- different non-empty invoice numbers;
- different non-empty supplier VAT identifiers;
- incompatible suppliers;
- two independently complete invoice headers and totals;
- a second page that clearly starts a new invoice.

Hard split evidence always takes precedence over weak merge evidence. Missing
fields are neutral rather than treated as equality.

A small dynamic-programming pass chooses the highest-confidence sequence of
non-overlapping one-page and two-page groups. The decision records its score and
bounded evidence codes. Thresholds are constants covered by fixture tests, not
hidden runtime tuning knobs in the first version.

### Stage 3: consolidated extraction

For each accepted one-page group, the normalized invoice candidate returned by
its Stage 1 analysis is authoritative; the CLI does not submit that page a
second time. Each accepted two-page group is analyzed again as one document.
For PDF input, the broker sends the original PDF with the selected consecutive
page range. For two image inputs, the CLI constructs an in-memory two-page PDF
before calling the broker.

Consolidated extraction is necessary for multi-page groups because independently
merging financial fields and line items can duplicate values or choose a total
from the wrong page. The normalized consolidated result is authoritative for a
two-page group. For a singleton, only the `InvoicePageProbe` portion is grouping
evidence; its associated normalized invoice candidate is the authoritative
extraction result.

If a grouping decision is close to its threshold or contradictory evidence is
present, the result is retained with `requires_review: true` and a
`grouping_ambiguous` evidence code. Ambiguity must never silently discard a page.
With `--strict`, ambiguity, extraction failure, or any other condition that
sets `requires_review: true` produces a nonzero exit after all eligible inputs
have been processed.

## Structured invoices

Structured UBL, CII, and Factur-X extraction remains the first step in `file`
mode so these documents do not consume metered provider calls. The current
parser scans a whole PDF and cannot attribute an embedded XML stream to a page,
so it must not short-circuit `page` or `auto` mode before page groups have been
established. In those modes, structured extraction may run only on a materialized
logical group for which complete page provenance is already known.

A structured payload represents one logical invoice. If a PDF contains both an
embedded structured invoice and unrelated pages, `file` mode follows its stated
one-file/one-invoice contract; operators must use `page`, `auto`, or a manifest
to account for the unrelated pages.

This preserves the current precedence implemented in `src/invoice.rs` and the
invoice worker.

## Broker and integration contract changes

The existing implementation requires the following backward-compatible
extensions.

### Provider-neutral domain boundary

Add a broker-internal invoice provider abstraction. Keep provider-native request
and response types inside each adapter; grouping and CLI modules depend only on
domain types.

The conceptual interface is:

```rust
#[async_trait::async_trait]
pub trait InvoiceExtractionProvider: Send + Sync {
    fn descriptor(&self) -> &InvoiceProviderDescriptor;

    async fn analyze(
        &self,
        request: ProviderInvoiceRequest<'_>,
    ) -> Result<ProviderInvoiceResult, InvoiceProviderError>;
}
```

The concrete names may change during implementation, but the separation must
remain. Important domain types include:

- `InvoiceProviderId`, a validated newtype rather than a free-form string;
- `InvoiceProviderDescriptor`, containing provider, model, version, supported
  media, maximum source size, maximum pages, page-selection support,
  page-probe support, and multi-page support;
- `InvoiceTask::{Extract, PageProbe}`;
- `PageNumber` and normalized inclusive `PageRange` newtypes;
- `ProviderInvoiceRequest`, borrowing source bytes and typed page selection;
- `ProviderInvoiceResult::{Invoice(ProviderExtractResult),
  PageProbe(ProviderPageProbeResult)}`, where a page-probe result contains both
  the closed grouping probe and the complete normalized single-page invoice
  candidate derived from the same provider response;
- `InvoiceProviderError`, a closed error enum with rejected, unauthorized,
  rate-limited, unavailable, unknown-outcome, too-large, and contract-drift
  classes.

Provider selection is policy owned by the broker. Configuration defines a
primary provider and an optional ordered fallback list. A request may narrow
that allowlisted order but cannot select an unconfigured provider. Fallback is
allowed only when the previous provider definitively rejected the request before
acceptance or reported a safe, known retryable failure. It is forbidden after
an unknown outcome because another submission may duplicate billable work.

Capability negotiation happens before submission. For example, a provider that
cannot select individual PDF pages cannot serve page probes directly; the
broker either uses a bounded materialized page supplied by the CLI or moves to
the next configured capable provider. An LLM-backed adapter may accept rendered
page images while Azure accepts an original PDF plus page ranges. These details
must not leak into the CLI output schema.

Use `Arc<dyn InvoiceExtractionProvider>` in an immutable provider registry built
at broker startup. Avoid global mutable provider state, string-based dispatch,
and provider-specific branching in request handlers.

### LLM-backed provider requirements

Future LLM-backed adapters implement the same provider trait and are treated as
untrusted document processors, not general agents. Each adapter must:

- use a checked-in, versioned prompt and a strict structured-output schema;
- place document text/images only in the provider's untrusted input position,
  never interpolate them into system or developer instructions;
- disable tools, browsing, URL fetching, code execution, and other external
  side effects;
- deserialize into typed provider DTOs with unknown fields rejected and then
  normalize into the shared invoice domain;
- validate decimal, currency, date, page, item, and total invariants locally;
- report provider/model/prompt/schema versions and bounded usage metadata;
- return absent confidence when the provider has no calibrated field confidence
  rather than inventing a score;
- force review when required fields are absent, arithmetic is inconsistent, or
  the provider cannot supply calibrated evidence needed by policy;
- derive only the closed `InvoicePageProbe` signals needed for grouping and
  discard unrestricted model prose;
- follow the same unknown-outcome and safe-fallback rules as native providers.

Provider-specific DTOs, prompts, authentication, response parsing, and usage
accounting remain inside the adapter. No provider may add arbitrary JSON fields
to the stable CLI schema.

### Asynchronous broker job contract

The CLI uses a new asynchronous invoice-job API rather than the existing
synchronous `/v1/extract` route:

```text
GET    /v1/invoice-capabilities
POST   /v1/invoice-jobs
GET    /v1/invoice-jobs/{job_key}
DELETE /v1/invoice-jobs/{job_key}
```

The authenticated capabilities route returns the broker instance ID, ordered
provider descriptors, accepted input limits, and job-contract version. The CLI
uses this response for preflight validation and dry-run estimates. It contains
no endpoint, secret, quota consumption, or other sensitive configuration.

The client supplies a stable `job_key` and source SHA-256 digest. The key is
derived from a random run identifier, logical group identifier, task, selected
pages, and normalized provider policy; it never includes invoice content or
business identifiers. Repeating `POST` with the same key and digest returns the
existing job. Reusing a key with different input or selection returns conflict.

The broker fully receives and validates the bounded body, registers the job,
and returns `202 Accepted` before background provider submission begins. The
client polls by job key. The provider operation URL, credentials, and raw
response never cross the broker boundary. Completed results and failures use
typed, versioned JSON envelopes.

The initial implementation may use a bounded in-memory job registry with TTL,
maximum job count, maximum retained result bytes, and explicit deletion. The
broker publishes a random `broker_instance_id` from readiness and every job
response. If a transport failure occurs, the CLI may safely repeat a create or
poll only while the broker instance identity is unchanged. If the broker
restarts and an unresolved key is no longer known, the CLI records
`unknown_outcome`; it must not resubmit automatically. This prevents duplicate
billable work without requiring provider operation URLs to be persisted.

Source bytes exist only in the bounded queued/running job and are dropped as
soon as provider submission no longer needs them. Completed registry entries
retain only normalized results, typed errors, digests, and bounded metadata.
Eviction never writes source or provider bodies to disk.

Deletion has state-specific semantics and is idempotent. A queued job that has
not begun provider submission is cancelled and its source bytes are removed. A
submitting, running, or unknown-outcome job cannot be deleted: the broker
returns conflict with its current state so the client retains a pollable
idempotency record. Completed, failed, and cancelled jobs may be deleted, but
the broker retains a bounded digest-only tombstone until the original TTL so
the same key cannot create duplicate provider work. Deletion never releases a
page-budget reservation for work that may have reached a provider. The initial
API does not claim to cancel provider-side work.

Provider work runs in broker-owned Tokio tasks tracked by a `JoinSet` or
equivalent structured task owner. Shutdown stops admission, waits for a bounded
drain interval, and marks unresolved work as unknown. No detached task may
silently outlive broker state.

The existing synchronous route remains unchanged for the current worker during
the first delivery. A later migration may move the worker to the job API after
separate compatibility qualification.

### Error and retry contract

The job status envelope preserves a privacy-safe closed failure stage
(`admission`, `validation`, `provider`, `result`, or `lifecycle`), a closed error
class, and an optional bounded `retry_after_seconds`. Azure 429 responses must
no longer collapse into an undifferentiated 502 for CLI jobs. Authenticated
request validation and admission failures use the same structured envelope;
authorization failures remain plain HTTP errors. Provider execution failures
are terminal or retryable job states in the JSON envelope. Raw upstream error
text and provider response bodies are never returned.

The CLI retry matrix is explicit:

- validation, authentication, too-large, and contract errors are never retried;
- rate limits are retried after the bounded provider delay;
- known pre-acceptance unavailability receives bounded exponential backoff with
  jitter;
- polling transport errors retry against the same job and broker instance;
- unknown provider outcomes and broker-instance changes are never resubmitted;
- a retry never changes provider after an operation may have been accepted.

This job contract replaces reliance on one long HTTP request, whose timeout can
otherwise expire while Azure is still polling and tempt the client to create a
second paid analysis.

### Broker authorization and admission

The invoice CLI route uses its dedicated scoped bearer token. Authorization is
constant-time and route-specific. Existing worker tokens retain only their
current access.

Client concurrency is not a billing control. The broker also enforces a bounded
invoice-job queue, provider-specific concurrent request limit, and minimum
submission interval shared by all CLI processes. Limits are configured at
startup and exposed only as bounded readiness and metrics state. Queue overflow
returns a retryable admission error before provider acceptance.

The first version has operator-wide admission limits rather than a workshop
quota because the CLI has no workshop identity or PostgreSQL dependency. In
addition to concurrency and minimum interval, configure a bounded per-provider
page budget over a fixed or sliding time window for the lifetime of one broker
instance. This is a cost circuit breaker, not durable monthly accounting, and it
resets on restart. Help and operations documentation must state this clearly.
Adding workshop attribution or durable quotas later requires authenticated
identity and server-side accounting, not a trusted command-line flag.

### Azure client

Extend `src/integrations/azure.rs` with an invoice analysis request carrying an
optional validated page selection. The page selection must be generated from a
typed representation, not accepted as an arbitrary query fragment.

Implement Azure as the first `InvoiceExtractionProvider` adapter while keeping
the existing `analyze` and `analyze_model` compatibility methods for current
callers. The adapter validates the operation URL origin, bounds response size,
respects provider `Retry-After`, polls asynchronously, derives typed page probes
before fallback normalization, and maps native failures into
`InvoiceProviderError` without exposing provider bodies.

### Extraction broker

Add the job routes to `src/extraction_broker.rs` and extend the internal invoice
request with optional page selection. Validation must enforce:

- page numbers greater than zero;
- ascending, non-overlapping ranges;
- a bounded number of selected pages;
- page selection only for PDFs;
- the existing media and source-size limits.

The broker continues to own all provider credentials and provider metrics.
Existing worker requests without page selection retain their current behavior.

### Broker client

Add a typed job client and page-aware invoice request to
`src/integrations/extraction.rs`. Preserve the current
`invoice(source, mimetype)` method and synchronous response contract as a
compatibility wrapper for the existing worker.

### Normalization

The current `normalize_azure` function reads only `documents[0]`. Add a
page-aware normalization API that:

- validates every returned document object;
- records each document's bounded page regions;
- normalizes fields through the existing decimal and date rules;
- applies the same confidence and review logic;
- rejects overlapping or invalid page attribution;
- allows the existing single-invoice worker contract to select exactly one
  normalized document.

The current worker must not change behavior as an accidental side effect of
adding multi-document normalization.

## CLI modules

Refactoring the current extraction code is explicitly in scope when it creates a
clean shared domain boundary. Refactors must be behavior-preserving for the
invoice worker and existing broker routes and should be separated into reviewable
commits from new CLI behavior where practical.

Use a layered module layout:

- `src/bin/mb-invoice-extract.rs` for argument parsing, process setup, stdout,
  stderr, and exit codes;
- `src/invoice/mod.rs` or the existing `src/invoice.rs` for normalized invoice
  domain types and compatibility functions;
- `src/invoice/provider.rs` for provider traits, capabilities, requests,
  results, and typed errors;
- `src/invoice/batch.rs` for the application workflow, grouping, retries, and
  aggregate results;
- `src/invoice/input.rs` for bounded input expansion, PDF inspection, page
  references, and manifests;
- `src/invoice/grouping.rs` for pure scoring and sequence optimization;
- `src/invoice/pdf.rs` for RAII-managed page/image materialization when needed;
- provider adapters remain under `src/integrations/` and do not own grouping or
  output policy;
- a `[[bin]]` entry in `Cargo.toml`;
- the executable to the container build and release contract if the supported
  operational path is running it from the control-plane image.

Use `clap` derive for this non-trivial command surface. Typed enums and validated
newtypes are preferable to manual string dispatch. Use `serde` structs with
`deny_unknown_fields` for manifests and versioned API envelopes, `thiserror` for
domain errors, borrowed byte slices where ownership is unnecessary, and
`BTreeMap` or explicitly sorted vectors wherever output ordering is observable.

Do not panic on user input or provider data. Avoid `unwrap` and `expect` outside
tests and statically proven initialization. Bound all conversions, use checked
arithmetic for page and size totals, and keep cancellation safe. Temporary files
and partial output use RAII guards; aggregate output is renamed atomically only
after serialization and flush succeed.

Use a Tokio `Semaphore` plus ordered result collection for bounded concurrency.
Do not hold a semaphore permit while sleeping for admission or retry backoff.
Background tasks must be owned and joined; avoid detached `tokio::spawn` calls.

### PDF inspection and page accounting

Use `lopdf` page-tree inspection (`get_pages` or its current equivalent) as the
canonical PDF page count. Do not reuse the worker's byte-pattern page estimator.
Load PDFs with explicit decompression, object, recursion, and total-size bounds;
detect encryption before provider submission. Dry-run, manifests, grouping, and
the final coverage check all use the same inspected page inventory.

For every sequence, represent coverage as typed page identities rather than
integer counts. Before output, prove that every identity occurs exactly once in
an invoice result or error record. Duplicate, missing, or foreign page
identities are an internal contract error.

Image dimensions and decoded allocation are checked before PDF assembly.
Orientation and physical page size are deterministic and covered by fixtures.

## Output contract

The aggregate JSON schema is versioned independently of every provider response.

```json
{
  "schema_version": 1,
  "run": {
    "group_mode": "auto",
    "provider_policy": [
      {"provider": "azure-document-intelligence", "model": "prebuilt-invoice"}
    ],
    "broker_instance_id": "..."
  },
  "invoices": [
    {
      "id": "invoice-0001",
      "sources": [
        {
          "path": "batch.pdf",
          "pages": [1, 2],
          "sha256": "..."
        }
      ],
      "grouping": {
        "method": "auto",
        "confidence": 0.94,
        "evidence": [
          "same_supplier_vat",
          "page_sequence_1_of_2"
        ]
      },
      "invoice": {
        "supplier_name": "Example Supplier",
        "supplier_vat": "FR...",
        "invoice_number": "INV-2026-42",
        "invoice_date": "2026-08-15",
        "due_date": "2026-09-15",
        "currency": "EUR",
        "untaxed_amount": "100.00",
        "tax_amount": "20.00",
        "total_amount": "120.00",
        "lines": []
      },
      "field_confidence": {},
      "requires_review": false,
      "extraction_origin": "provider",
      "provider": {
        "id": "azure-document-intelligence",
        "model": "prebuilt-invoice",
        "adapter_version": "1",
        "prompt_version": null,
        "schema_version": "invoice-v1"
      }
    }
  ],
  "errors": []
}
```

Output requirements:

- `--format json` emits one aggregate object.
- `--format jsonl` emits one invoice or error record per line.
- Ordering follows resolved input and page order, regardless of request
  completion order.
- Errors contain bounded error codes, input/page references, and retryability,
  but no provider body or document content.
- `extraction_origin` is a closed enum with `structured` and `provider` values.
  `provider` metadata is required for provider extraction and is `null` for
  local structured extraction.
- Provider metadata has a closed shape containing provider ID, model,
  adapter version, normalized schema version, and optional prompt version; it
  cannot carry arbitrary native response fields.
- Source paths may be made relative to the invocation directory for
  reproducibility; absolute path emission is opt-in if needed.
- `--pretty` affects aggregate JSON only.
- Output files are written atomically so a failed run does not leave apparently
  complete JSON.

For a run containing only locally structured invoices, `provider_policy` is an
empty list and `broker_instance_id` is `null`. Such a run does not require a
broker connection or broker token. The CLI expands and inspects inputs and
attempts eligible structured extraction before deciding whether provider
preflight and credentials are required. If any logical group requires metered
extraction, broker configuration and preflight are mandatory for the whole
provider-backed portion of the run.

JSONL preserves the same deterministic ordering. When writing to a file, records
are staged in a temporary file and atomically renamed. When writing JSONL to
stdout, completed records may be buffered until preceding input ordinals are
available; `--unordered` may be added later but is not part of version one.

Raw provider responses are excluded from version one. A later diagnostic mode
must receive a separate privacy and size review.

## Failure and exit behavior

The default is best-effort batch processing:

- one invalid or failed input produces an error record;
- independent inputs continue processing;
- `--fail-fast` stops admission of new work;
- transient admission and known pre-acceptance provider failures receive bounded
  retries with jitter under the explicit job retry matrix;
- transport recovery polls or recreates only the same idempotent job on the same
  broker instance;
- unknown provider outcomes and broker-instance changes are recorded and never
  automatically resubmitted;
- `--strict` exits nonzero for any error, incomplete page coverage, or invoice
  result with `requires_review: true`, including grouping ambiguity, missing
  required fields, low or unavailable confidence required by policy, and
  arithmetic inconsistency.

Proposed exit codes:

- `0`: processing completed under the selected policy;
- `1`: configuration, invocation, or fatal broker failure;
- `2`: completed with extraction errors or any review-required result under
  `--strict`.

The JSON output is the authoritative per-item status. Exit codes remain coarse.

## Billing, safety, and privacy controls

The CLI creates billable provider work without the worker's per-workshop usage
reservation. Client-side safeguards and broker-side admission both apply.
Therefore the implementation must:

- require `--yes` before any metered submission;
- offer `--dry-run` with file count, page count, grouping mode, and a conservative
  maximum analyzed-page estimate;
- state that auto mode analyzes every page once, reuses each accepted
  singleton's normalized candidate, and analyzes accepted multi-page groups
  again; safe provider fallback can further increase the upper bound;
- default to a single concurrent provider request;
- enforce the configured queue, concurrency, and submission interval in the
  broker across all CLI processes;
- provide bounded file, page, total batch, and in-memory PDF sizes;
- reject encrypted, malformed, and unsupported PDFs before submission;
- use structured extraction first;
- avoid logging input bytes, unrestricted OCR text, secrets, or full provider
  envelopes;
- hash source content for traceability without using the digest as a tenant or
  provider metric label;
- clean up temporary material on both success and failure.

Provider failover must be included in the dry-run upper bound. The CLI prints
the configured provider policy and capabilities before confirmation without
revealing endpoints or credentials.

A future resumable cache may store normalized page probes keyed by source digest,
broker contract version, model, API version, and selected pages. It is deferred
from the first implementation unless real batch sizes make restart cost
unacceptable.

## Tracing and operational logging

Use the repository's existing `tracing`, OpenTelemetry propagation, and safe
error-reporting conventions. The CLI initializes a dedicated service name such
as `mb-invoice-extract`; the broker continues using
`mb-document-extraction-broker`. CLI logs always go to stderr so JSON stdout is
clean.

Create spans at these boundaries:

- `invoice_cli_run`: run ID, grouping mode, input count, dry-run, strict mode;
- `invoice_input`: input ordinal, media class, page count, bounded byte-size
  class, and a short non-metric digest correlation field;
- `invoice_group`: sequence ordinal, group ordinal, page count, grouping method,
  evidence codes, review flag;
- `invoice_broker_job`: job key, broker instance ID, task, provider policy,
  attempt, and job state;
- `invoice_provider_call`: provider, model, operation, outcome, retry class, and
  elapsed time.

Use `#[tracing::instrument(skip_all, fields(...))]` on async application and
adapter boundaries where it improves consistency. Propagate the current trace
context through CLI-to-broker and broker-to-provider HTTP calls. A broker
background job explicitly links or parents its provider span to the submission
context captured when the job was registered.

Never log or attach as span fields:

- source bytes or base64;
- OCR text;
- supplier, customer, invoice number, VAT number, addresses, totals, or line
  descriptions;
- authorization values, provider endpoints containing query secrets, or
  provider operation URLs;
- full local paths by default.

Errors use stable classes and safe chains rather than debug-printing provider
bodies. High-cardinality identifiers may appear in traces and structured logs
when needed for one-run correlation but never in Prometheus metric labels.
Metrics retain bounded provider, model family, operation, outcome, and error
class dimensions.

Support `--log-format compact|json` and normal `RUST_LOG` filtering. Logging
configuration failure is a startup error; it must not fall back to mixing logs
with JSON output.

## Testing plan

### Unit tests

- Input extension and media detection.
- Stable directory and page ordering.
- Page-range parsing and validation.
- Manifest overlap and missing-page rejection.
- Azure normalization across zero, one, and multiple `documents` entries.
- provider capability selection and safe fallback rules;
- provider fallback prohibited after unknown outcomes;
- `InvoicePageProbe` construction before fallback line insertion;
- reuse of the normalized Stage 1 candidate for singleton groups without a
  duplicate provider call;
- LLM DTO rejection of prose, unknown fields, invalid decimals, inconsistent
  totals, and prompt-injection-shaped document content;
- missing or uncalibrated LLM confidence forces review under policy;
- Page-region validation.
- Group scores for strong merge, strong split, missing fields, and conflicting
  evidence.
- Non-overlapping optimal grouping for sequences such as `1, 2, 1` and
  `2, 1, 2` pages per invoice.
- Review behavior at score thresholds.
- JSON and JSONL schema fixtures.
- Exit policy aggregation.
- `lopdf` page inventory versus malformed and encrypted fixtures.
- exact page-identity coverage with duplicate and missing pages.

### Broker tests

Use `wiremock` to verify:

- correct `pages` query generation;
- rejection of invalid ranges and page selection on images;
- unchanged requests from the existing worker;
- asynchronous jobs, idempotent create, digest conflict, TTL, deletion, and
  broker-instance identity;
- deletion state transitions, running-job conflict, digest-only tombstones, and
  page-budget retention after possible provider acceptance;
- capability discovery contains only allowlisted bounded fields;
- asynchronous provider polling and preservation of bounded `Retry-After`;
- scoped CLI tokens cannot access inventory or product routes and worker tokens
  do not implicitly gain CLI-job authority;
- queue, concurrency, and minimum-interval admission across multiple clients;
- unknown outcomes are never resubmitted or failed over;
- bounded error responses;
- provider metrics retain bounded, privacy-safe dimensions.

### CLI integration fixtures

Use a stub extraction broker and deterministic fixtures representing:

- a one-page PDF invoice;
- a two-page PDF invoice;
- a mixed PDF containing one-page, two-page, and one-page invoices;
- adjacent JPEG and PNG pages forming one invoice;
- two complete invoices that must not merge;
- an ambiguous continuation that must require review;
- structured UBL/CII/Factur-X input that must not call the broker;
- structured-only output with `extraction_origin: structured`, null provider
  metadata, and no required broker configuration;
- manifest rejection for mixed PDF/image, multiple-PDF, and non-consecutive PDF
  groups, plus ordered multi-image materialization;
- one failed item in an otherwise successful batch;
- deterministic ordering with concurrent completions.
- trace propagation across CLI, job registration, background execution, and
  provider calls without sensitive span fields.
- a second fake provider with different capabilities to prove the domain and
  CLI are not Azure-shaped.

No automated test should require paid Azure access. A separate opt-in smoke test
may exercise a configured live broker.

## Documentation and operational delivery

- Add CLI usage to `README.md` or a dedicated runbook.
- Document broker reachability and token configuration.
- Document that the CLI does not write to Odoo or Paperless.
- Document provider billing behavior, safe fallback, and auto-mode
  amplification.
- Document provider selection, capabilities, fallback safety, and how to add a
  new native or LLM-backed provider adapter.
- Document the scoped CLI token, broker-side admission limits, job TTL, and
  unknown-outcome recovery procedure.
- Document privacy-safe tracing fields and prohibited log content.
- Document the manifest format and provide a checked-in example.
- Publish the JSON schema or representative fixtures for downstream consumers.
- Add the binary and required configuration to the release contract when the
  container image is the supported distribution method.

## Delivery phases

### Phase 1: behavior-preserving domain refactor

1. Extract normalized invoice types, provider traits, capabilities, typed page
   selection, and typed provider errors from Azure-specific control flow.
2. Implement Azure behind the provider adapter while retaining compatibility
   wrappers.
3. Add page-aware, multi-document normalization and typed page probes before
   fallback values are inserted.
4. Add a fake second provider adapter in tests to prove provider independence.
5. Prove the existing worker and synchronous broker route remain unchanged.

### Phase 2: safe broker jobs and admission

1. Add the scoped invoice CLI token and route authorization.
2. Add the bounded asynchronous job registry, idempotent create, polling,
   deletion, broker instance identity, and structured task ownership.
3. Preserve typed errors and `Retry-After` through job status.
4. Add provider-aware queue, concurrency, submission-interval, and per-window
   page-budget admission.
5. Add tracing spans and context propagation across background jobs.

### Phase 3: deterministic CLI

1. Add `clap` commands, typed input expansion, reliable PDF inspection, and
   explicit sequence boundaries.
2. Implement `file`, `page`, and `manifest` modes.
3. Add versioned JSON and JSONL output with exact page coverage.
4. Add dry-run, `--yes`, the safe job retry matrix, and partial failure
   handling.

This phase produces a useful CLI without relying on automatic grouping.

### Phase 4: automatic one/two-page grouping

1. Add page probes and bounded grouping evidence.
2. Implement adjacent-pair scoring and optimal non-overlapping grouping.
3. Add consolidated two-page extraction.
4. Add in-memory PDF construction for adjacent images.
5. Add ambiguity and strict-mode behavior.

### Phase 5: packaging and qualification

1. Add the binary to the supported image and release contract.
2. Complete fixture, broker, and CLI integration tests.
3. Add documentation and example manifests.
4. Run formatting, checks, linting, unit tests, and release-contract validation.

## Acceptance criteria

The work is complete when:

- the CLI processes mixed PDF, PNG, and JPEG batches;
- `file`, `page`, `auto`, and manifest grouping behave deterministically;
- a mixed PDF with one-page and two-page invoices produces one normalized JSON
  object per invoice with complete page provenance;
- every input page is accounted for by either an invoice result or an error;
- ambiguous grouping is visible and reviewable;
- structured invoices avoid metered provider submission where their selected
  grouping mode permits local extraction;
- provider credentials remain confined to the broker;
- adding a second invoice provider requires a new adapter and configuration but
  no CLI, manifest, grouping, or output-schema changes;
- retries cannot duplicate work after an unknown provider outcome;
- broker-side admission applies across concurrent CLI processes;
- the CLI and broker emit trace-correlated, privacy-safe structured logs without
  contaminating JSON stdout;
- existing invoice-worker behavior and contracts remain compatible;
- output is stable, versioned, machine-readable, and free of source bodies and
  secrets;
- paid-provider use requires explicit confirmation and can be estimated with
  `--dry-run`;
- automated tests do not require live Azure access.

## Primary implementation locations

- `src/invoice.rs`, potentially refactored into `src/invoice/`
- `src/integrations/azure.rs`
- `src/integrations/extraction.rs`
- `src/extraction_broker.rs`
- `src/invoice/provider.rs` (new after module refactor)
- `src/invoice/batch.rs` (new after module refactor)
- `src/invoice/input.rs` (new after module refactor)
- `src/invoice/grouping.rs` (new after module refactor)
- `src/invoice/pdf.rs` (new after module refactor)
- `src/bin/mb-invoice-extract.rs` (new)
- `Cargo.toml`
- `Dockerfile`
- `deploy/release-contract.json`
- `deploy/configuration-spec.json`
- `deploy/compose.yml`
- CLI fixtures and documentation
