# ADR 0010: Rust workspace and capability boundaries

- Status: accepted for incremental adoption
- Date: 2026-09-04
- Decision owners: control-plane maintainers

## Context

The control plane is currently one Rust package. Domain policy, durable wire
contracts, PostgreSQL access, HTTP applications, workers, and deployment-driver
code can therefore refer to one another without Cargo expressing the intended
architecture. The package also exposes its PostgreSQL pool, stores secrets in
broad configuration objects, and has accumulated tests which infer properties
by searching Rust source text. Those conveniences make dependency cycles and
authority expansion easy to introduce and difficult to review.

This decision defines the boundaries that apply before, during, and after the
incremental workspace extraction. It does not authorize a protocol, schema,
queue, binary, filesystem-format, digest, or deployment-topology change.

## Decision

### Dependency direction

The target packages and only allowed dependency direction are:

```text
application binaries/facades --> control-process-runtime
        |
        v
control-api  control-worker  control-driver
        \         |         /
         control-persistence
                  |
                  v
          control-contracts
                  |
                  v
            control-domain
```

`control-domain` contains pure identifiers, validation, policy, and error
vocabulary. `control-contracts` owns dependency-light HTTP and durable wire
DTOs. `control-persistence` implements typed PostgreSQL capabilities.
Application packages compose capabilities and effects; they do not depend on
one another. The diagram is transitive: lower layers must not import an
application or compatibility facade.

`control-process-runtime` is a dependency-light binary-composition capability.
It owns operating-system shutdown observation and generic service-drain
supervision, and depends only on Tokio, tracing, and `thiserror`. It owns no
configuration, telemetry installation, application state, or durable effects.

Ports are introduced only for an external effect, an authority boundary, or a
useful testing seam. A concrete helper does not receive a trait merely because
it moves packages. Similar-looking workflows stay separate unless they share
knowledge and invariants.

### SQL ownership and authority

`control-persistence` is the canonical owner of production SQL. Application
code requests a named, use-case-sized capability and receives named rows or
domain values. Atomic workflows remain together; this decision does not create
a generic repository layer or one-method DAO wrappers.

Tenant SQL is available only through a transaction-scoped workshop capability.
No public raw tenant pool, pool clone, or executor escape hatch may be added.
Fleet and control-plane SQL capabilities must similarly expose the narrowest
authority needed by the caller. Tests may use privileged pools as fixtures,
but that access is not production API precedent.

Existing migrations and `_sqlx_migrations` checksums are immutable. Extraction
of SQL changes Rust ownership only, not statements, bind order, transaction
boundaries, lock order, grants, or runtime roles.

### Secrets

Secret material is represented by redacting wrapper types and is resolved at a
narrow integration boundary. Bootstrap configuration is consumed into typed
capabilities; broad handler and application state must not retain provider
tokens, database URLs, or secret payloads merely for later lookup. Substates
receive only the capability required by their routes.

Secrets, secret references where sensitive, database URLs, request payloads,
and provider responses must not be logged or included in unbounded error
displays. Environment and filesystem reads happen during startup or inside an
explicit secret resolver, never opportunistically in request or job handlers.

### Protocol ownership

Every wire protocol has one canonical contract owner. Shared JSON DTOs, enum
spellings, version constants, omission/default rules, and rejection behavior
live in `control-contracts`. Transport adapters own HTTP mechanics and domain
conversion remains outside the contract package.

Extraction job v1 is the first extraction target. Its JSON names and values,
headers, optional-field behavior, and unsupported-version behavior remain
compatible. Additive optional fields with explicit defaults may remain v1;
required fields, semantic changes, renamed fields, and new variants of closed
enums require v2. Durable queue payloads follow the same single-owner rule.

### Source-inspection tests

Tests must prove observable behavior, typed authority, compiler rejection, SQL
behavior, or stable serialized values. A test that loads Rust source and checks
substrings is not architectural proof: formatting, helper extraction, aliases,
and comments can change its result without changing behavior.

The baseline scans are registered in
`docs/architecture/source-inspection-test-inventory.md`. A temporary ratchet
rejects any registry drift. The registry may only shrink. Each registered test
has a behavioral, compiler-enforced, structured SQL, lint, or retirement
decision and reaches zero through the remediation waves. The ratchet itself is
only migration bookkeeping.

### Compatibility facade

The root `mb-control-plane` package remains a temporary compatibility facade
for existing binaries and in-repository callers. Moves may use narrow
re-exports at old paths only when immediate consumer migration is unsafe. Every
shim names its removal wave; new consumers use the canonical package path.

The facade is removed after all repository consumers, deployment commands, and
binary entry points use the extracted packages. It must not acquire new domain
logic, SQL, protocol definitions, or secret authority while it exists.

## Enforcement and migration

Workspace extraction proceeds by vertical slice. Each slice first adds
semantic compatibility tests, moves ownership without changing behavior, then
migrates callers. Dependency checks reject application-to-application and
lower-to-higher imports. Formatting, Clippy with warnings denied, unit and doc
tests, focused PostgreSQL tests, and deployment gates run in proportion to the
slice.

Compatibility shims are reviewed as migration debt and removed in their named
wave. Source-scan entries are deleted only when their semantic replacement is
present or the asserted condition is deliberately retired.

## Consequences

- Cargo will eventually make most dependency-direction violations impossible.
- Database and secret authority become explicit in types and constructors.
- Protocol compatibility is testable independently of server and client types.
- Some temporary adapters and re-exports are necessary during migration.
- Tests may become more expensive where a substring assertion is replaced by a
  compiler, PostgreSQL, or fault-injection test; that cost buys real evidence.

## Rejected alternatives

- A big-bang workspace rewrite risks simultaneous protocol and runtime drift.
- Keeping a public pool and enforcing discipline by review leaves authority
  expansion unchecked.
- A generic repository layer obscures transaction and locking semantics.
- Treating source scans as permanent architecture tests preserves false proof.
- Duplicating wire DTOs per adapter makes compatibility depend on convention.
