#!/usr/bin/env python3
"""Validate the executable R0 Rust extraction ledgers.

This is intentionally a standard-library-only, source-tree check.  It does not
need a compiled workspace and therefore remains useful while crate extraction
changes Cargo metadata.
"""

from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path
import re
import sys
import tomllib


ROOT = Path(__file__).resolve().parents[1]
ARCH = ROOT / "docs" / "architecture"


class LedgerError(RuntimeError):
    """A deterministic ledger validation failure."""


def rows(path: Path, fields: tuple[str, ...]) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as source:
        lines = [line for line in source if not line.startswith("#") and line.strip()]
    reader = csv.DictReader(lines, delimiter="\t")
    if tuple(reader.fieldnames or ()) != fields:
        raise LedgerError(f"{path.relative_to(ROOT)}: expected header {fields!r}")
    result = list(reader)
    for number, row in enumerate(result, 2):
        if any(not row[field].strip() for field in fields):
            raise LedgerError(f"{path.relative_to(ROOT)}:{number}: empty field")
    return result


def migration_release(path: Path) -> str:
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("# schema_release="):
            return line.partition("=")[2]
    raise LedgerError(f"{path.relative_to(ROOT)}: missing schema_release comment")


def check_migrations() -> None:
    manifest = ARCH / "rust-migration-manifest.tsv"
    entries = rows(manifest, ("filename", "sha256"))
    filenames = [entry["filename"] for entry in entries]
    if len(filenames) != len(set(filenames)):
        raise LedgerError("migration manifest contains duplicate filenames")
    actual = sorted(path.name for path in (ROOT / "migrations").glob("*.sql"))
    if filenames != actual:
        raise LedgerError(
            "migration filename set/order differs: "
            f"manifest={filenames!r}, tree={actual!r}"
        )
    for entry in entries:
        digest = hashlib.sha256(
            (ROOT / "migrations" / entry["filename"]).read_bytes()
        ).hexdigest()
        if digest != entry["sha256"]:
            raise LedgerError(f"migration digest differs: {entry['filename']}")
    newest = filenames[-1].removesuffix(".sql")
    declared = migration_release(manifest)
    if declared != newest:
        raise LedgerError(f"manifest schema release {declared!r} is not newest {newest!r}")
    persistence = ROOT / "crates" / "control-persistence" / "src" / "lib.rs"
    match = re.search(
        r'pub const EMBEDDED_SCHEMA_RELEASE: &str = "([^"]+)";',
        persistence.read_text(encoding="utf-8"),
    )
    if match is None or match.group(1) != declared:
        found = None if match is None else match.group(1)
        raise LedgerError(
            f"control-persistence schema release {found!r} differs from {declared!r}"
        )


APPLICATION_FILES = {
    "control-worker": re.compile(r"^src/(?:worker(?:_config)?\.rs|workers/.*\.rs)$"),
    "control-api": re.compile(r"^src/(?:api(?:_error)?\.rs|auth\.rs|api/.*\.rs)$"),
    "control-driver": re.compile(r"^src/(?:docker_driver\.rs|docker_driver/.*\.rs)$"),
}


def application_imports() -> set[tuple[str, str]]:
    found: set[tuple[str, str]] = set()
    pattern = re.compile(r"\bcrate::([A-Za-z_][A-Za-z0-9_]*)")
    for path in (ROOT / "src").rglob("*.rs"):
        relative = path.relative_to(ROOT).as_posix()
        for application, matcher in APPLICATION_FILES.items():
            if matcher.match(relative):
                found.update(
                    (application, imported)
                    for imported in pattern.findall(path.read_text(encoding="utf-8"))
                )
    return found


def check_imports() -> None:
    entries = rows(
        ARCH / "rust-import-ledger.tsv",
        ("application", "root_import", "destination", "prerequisite", "scope", "class"),
    )
    keys = [(entry["application"], entry["root_import"]) for entry in entries]
    if len(keys) != len(set(keys)):
        raise LedgerError("import ledger contains duplicate application/root rows")
    if set(keys) != application_imports():
        missing = sorted(application_imports() - set(keys))
        stale = sorted(set(keys) - application_imports())
        raise LedgerError(f"import ledger differs: missing={missing!r}, stale={stale!r}")
    allowed_destinations = {
        "control-domain", "control-contracts", "control-persistence",
        "control-worker", "control-api", "control-driver", "control-driver-os",
        "control-runtime-secrets",
        "control-process-runtime",
        "worker-binary-composition", "api-binary-composition",
        "driver-binary-composition",
    }
    for entry in entries:
        if entry["destination"] not in allowed_destinations:
            raise LedgerError(f"unresolved import destination: {entry!r}")
        if entry["scope"] not in {"production", "development-only", "temporary"}:
            raise LedgerError(f"invalid import scope: {entry!r}")


def check_sql() -> None:
    entries = rows(
        ARCH / "rust-sql-ownership-ledger.tsv",
        ("source", "destination", "vertical", "tranche", "scope"),
    )
    sources = [entry["source"] for entry in entries]
    if len(sources) != len(set(sources)):
        raise LedgerError("SQL ledger contains duplicate source files")
    sql_pattern = re.compile(r"\bsqlx::(?:query|query_as|query_scalar|raw_sql)\b")
    test_module = re.compile(
        r"\n#\[cfg\(test\)\]\s*\n\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?mod \w+"
    )

    def production_text(path: Path) -> str:
        text = path.read_text(encoding="utf-8")
        marker = test_module.search(text)
        return text[: marker.start()] if marker else text

    actual = {
        path.relative_to(ROOT).as_posix()
        for path in (ROOT / "src").rglob("*.rs")
        if sql_pattern.search(path.read_text(encoding="utf-8"))
    }
    # Application crates must reach PostgreSQL through control-persistence, so
    # test fixtures (a trailing #[cfg(test)] module or a *_tests.rs file) are
    # exempt but production constructors are not.
    actual |= {
        path.relative_to(ROOT).as_posix()
        for path in (ROOT / "crates" / "control-driver" / "src").rglob("*.rs")
        if not path.name.endswith("_tests.rs")
        and sql_pattern.search(production_text(path))
    }
    if set(sources) != actual:
        raise LedgerError(
            f"SQL source ledger differs: missing={sorted(actual-set(sources))!r}, "
            f"stale={sorted(set(sources)-actual)!r}"
        )
    for entry in entries:
        if entry["destination"] != "control-persistence":
            raise LedgerError(f"raw SQL must resolve to control-persistence: {entry!r}")
        if entry["source"].startswith("crates/control-driver/"):
            raise LedgerError(
                f"control-driver may not hold production SQL, even temporarily: {entry!r}"
            )


def check_source_tests() -> None:
    batches = rows(
        ARCH / "rust-source-test-batches.tsv",
        ("source", "classes", "owner", "replacement_tranche"),
    )
    sources = [entry["source"] for entry in batches]
    if len(sources) != len(set(sources)):
        raise LedgerError("source-test batch ledger contains duplicate source files")
    registry = ROOT / "tools" / "rust-source-scan-allowlist.tsv"
    registered_sources: set[str] = set()
    for number, line in enumerate(registry.read_text(encoding="utf-8").splitlines(), 1):
        if not line or line.startswith("#"):
            continue
        fields = line.split("\t")
        if len(fields) != 3 or any(not field for field in fields):
            raise LedgerError(f"{registry.relative_to(ROOT)}:{number}: invalid registry row")
        registered_sources.add(fields[0])
    if set(sources) != registered_sources:
        raise LedgerError(
            "source-test batches do not exactly partition registered source owners"
        )
    allowed = set("EPTDBFCR")
    for entry in batches:
        classes = set(entry["classes"].split(","))
        if not classes or not classes <= allowed:
            raise LedgerError(f"invalid replacement class: {entry!r}")


def check_test_targets() -> None:
    entries = rows(
        ARCH / "rust-test-target-ledger.tsv",
        ("target", "destination", "tranche", "kind", "source_inspection"),
    )
    targets = [entry["target"] for entry in entries]
    if len(targets) != len(set(targets)):
        raise LedgerError("test-target ledger contains duplicate targets")
    actual = sorted(
        [
            path.relative_to(ROOT).as_posix()
            for path in (ROOT / "tests").glob("*.rs")
        ]
        + [
            path.relative_to(ROOT).as_posix()
            for path in (ROOT / "crates").glob("*/tests/*.rs")
        ]
    )
    if targets != actual:
        raise LedgerError(f"integration test-target ledger differs: {targets!r} != {actual!r}")
    allowed = {
        "mb-control-plane",
        "control-worker",
        "control-api",
        "control-contracts",
        "control-driver",
        "control-odoo-client",
        "control-persistence",
    }
    for entry in entries:
        if entry["destination"] not in allowed:
            raise LedgerError(f"invalid test destination: {entry!r}")
        target = entry["target"]
        if target.startswith("crates/"):
            package = target.split("/", 2)[1]
            if package != entry["destination"]:
                raise LedgerError(f"package test destination differs: {entry!r}")
        if entry["source_inspection"] not in {"yes", "no"}:
            raise LedgerError(f"invalid source-inspection marker: {entry!r}")


def rust_string_array(source: str, name: str) -> list[str]:
    match = re.search(
        rf"const\s+{re.escape(name)}:\s*\[&str;\s*\d+\]\s*=\s*\[(.*?)\];",
        source,
        re.DOTALL,
    )
    if match is None:
        raise LedgerError(f"missing Rust string array {name}")
    return re.findall(r'"([^"]+)"', match.group(1))


def ledger_metadata(path: Path) -> dict[str, str]:
    metadata: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.startswith("# ") or "=" not in line:
            continue
        key, _, value = line[2:].partition("=")
        if key in metadata or not key or not value:
            raise LedgerError(f"{path.relative_to(ROOT)}: invalid metadata {line!r}")
        metadata[key] = value
    return metadata


def rust_without_cfg_test_items(source: str) -> str:
    """Remove items directly guarded by ``#[cfg(test)]`` from Rust source.

    This intentionally small source check understands balanced Rust item braces
    and quoted strings. It is sufficient for distinguishing production uses
    from test helpers without making a compiled artifact part of the ledger
    check.
    """
    attribute = re.compile(r"(?m)^[ \t]*#\[cfg\(test\)\][ \t]*\n")
    output: list[str] = []
    cursor = 0
    while match := attribute.search(source, cursor):
        output.append(source[cursor:match.start()])
        item = match.end()
        while item < len(source) and source[item].isspace():
            item += 1
        brace = source.find("{", item)
        semicolon = source.find(";", item)
        if semicolon != -1 and (brace == -1 or semicolon < brace):
            cursor = semicolon + 1
            continue
        if brace == -1:
            raise LedgerError("cfg(test) Rust item has no terminator")

        depth = 1
        position = brace + 1
        quoted = False
        escaped = False
        while position < len(source) and depth:
            character = source[position]
            if quoted:
                if escaped:
                    escaped = False
                elif character == "\\":
                    escaped = True
                elif character == '"':
                    quoted = False
            elif character == '"':
                quoted = True
            elif source.startswith("//", position):
                newline = source.find("\n", position + 2)
                position = len(source) if newline == -1 else newline
            elif source.startswith("/*", position):
                closing = source.find("*/", position + 2)
                if closing == -1:
                    raise LedgerError("unterminated comment in cfg(test) Rust item")
                position = closing + 1
            elif character == "{":
                depth += 1
            elif character == "}":
                depth -= 1
            position += 1
        if depth:
            raise LedgerError("unterminated cfg(test) Rust item")
        cursor = position
    output.append(source[cursor:])
    return "".join(output)


def check_worker_queues() -> None:
    manifest = ARCH / "rust-worker-queues.tsv"
    entries = rows(
        manifest,
        (
            "queue",
            "service_name",
            "process",
            "compose_service",
            "tenant_domain",
            "deployment_driver",
        ),
    )
    queues = [entry["queue"] for entry in entries]
    if len(queues) != len(set(queues)):
        raise LedgerError("worker queue ledger contains duplicate queues")
    for field in ("service_name", "process", "compose_service"):
        values = [entry[field] for entry in entries]
        if len(values) != len(set(values)):
            raise LedgerError(f"worker queue ledger contains duplicate {field} values")
    for entry in entries:
        if entry["tenant_domain"] not in {"yes", "no"}:
            raise LedgerError(f"invalid tenant-domain marker: {entry!r}")
        if entry["deployment_driver"] not in {"yes", "no"}:
            raise LedgerError(f"invalid deployment-driver marker: {entry!r}")

    policy_source = (ROOT / "crates" / "control-worker" / "src" / "queue_policy.rs").read_text(
        encoding="utf-8"
    )
    policy_rows = re.findall(
        r'"([^"]+)"\s*=>\s*Self\s*\{\s*service_name:\s*"([^"]+)",\s*process_name:\s*"([^"]+)"\s*,?\s*\}',
        policy_source,
        re.DOTALL,
    )
    mapping = {queue: (service, process) for queue, service, process in policy_rows}
    if len(mapping) != len(policy_rows):
        raise LedgerError("control-worker policy contains duplicate queue process arms")
    expected_mapping = {
        entry["queue"]: (entry["service_name"], entry["process"])
        for entry in entries
    }
    if mapping != expected_mapping:
        raise LedgerError("control-worker queue/service/process mapping differs from ledger")

    compose_mapping: dict[str, str] = {}
    current_service: str | None = None
    service_line = re.compile(r"^  ([a-z0-9][a-z0-9-]*):\s*$")
    command_line = re.compile(
        r'^\s+command:\s*\["/usr/local/bin/control-worker",\s*"([^"]+)"\]\s*$'
    )
    for line in (ROOT / "deploy" / "compose.yml").read_text(encoding="utf-8").splitlines():
        if service := service_line.match(line):
            current_service = service.group(1)
        elif command := command_line.match(line):
            if current_service is None:
                raise LedgerError("control-worker deployment command has no service owner")
            if command.group(1) in compose_mapping:
                raise LedgerError("deployment contains a duplicate control-worker queue")
            compose_mapping[command.group(1)] = current_service
    expected_compose = {entry["queue"]: entry["compose_service"] for entry in entries}
    if compose_mapping != expected_compose:
        raise LedgerError("deployed control-worker queue commands differ from ledger")

    metadata = ledger_metadata(manifest)
    expected_metadata = {
        "canonical_policy": "crates/control-worker/src/queue_policy.rs",
        "production_consumer": "crates/control-worker/src/config.rs",
    }
    if metadata != expected_metadata:
        raise LedgerError(f"worker queue ownership metadata differs: {metadata!r}")

    policy_source = (ROOT / metadata["canonical_policy"]).read_text(encoding="utf-8")
    if queues != rust_string_array(policy_source, "WORKER_QUEUES"):
        raise LedgerError("canonical worker queue ownership differs from ledger")
    tenant_domain = {entry["queue"] for entry in entries if entry["tenant_domain"] == "yes"}
    if tenant_domain != set(rust_string_array(policy_source, "TENANT_DOMAIN_QUEUES")):
        raise LedgerError("tenant-domain queue ownership differs from ledger")
    deployment_driver = {
        entry["queue"] for entry in entries if entry["deployment_driver"] == "yes"
    }
    if deployment_driver != set(rust_string_array(policy_source, "DEPLOYMENT_DRIVER_QUEUES")):
        raise LedgerError("deployment-driver queue ownership differs from ledger")

    worker_library = (ROOT / "crates" / "control-worker" / "src" / "lib.rs").read_text(
        encoding="utf-8"
    )
    if not re.search(r"(?m)^pub mod queue_policy;\s*$", worker_library):
        raise LedgerError("control-worker does not expose its canonical queue policy")

    production_consumer = rust_without_cfg_test_items(
        (ROOT / metadata["production_consumer"]).read_text(encoding="utf-8")
    )
    required_decisions = {
        "validate_queue",
        "requires_tenant_domain",
        "requires_invoice_extraction",
        "requires_inventory_extraction",
        "requires_extraction_broker",
        "requires_rauthy",
        "requires_email_delivery",
        "requires_deployment_driver",
        "requires_privacy_driver",
        "requires_custom_hostname_provider",
        "requires_release_provenance",
        "requires_privacy_lookup_crypto",
        "requires_privacy_export_crypto",
        "requires_email_domain_provider",
    }
    policy_decisions = {"validate_queue"} | set(
        re.findall(r"(?m)^pub fn (requires_[a-z_]+)\s*\(", policy_source)
    )
    if policy_decisions != required_decisions:
        raise LedgerError(
            f"canonical worker queue policy decisions differ: {sorted(policy_decisions)!r}"
        )
    for function in sorted(required_decisions):
        if not re.search(
            rf"\bqueue_policy::{function}\s*\(\s*queue\s*\)",
            production_consumer,
        ):
            raise LedgerError(
                f"control-worker config does not consume queue policy decision {function}"
            )

    root_policy_consumers = []
    for path in (ROOT / "src").rglob("*.rs"):
        source = path.read_text(encoding="utf-8")
        if "control_worker::queue_policy" not in source:
            continue
        production_source = rust_without_cfg_test_items(source)
        if re.search(r"\bcontrol_worker::queue_policy\b", production_source):
            root_policy_consumers.append(path.relative_to(ROOT).as_posix())
    if root_policy_consumers:
        raise LedgerError(
            "root consumes canonical queue policy in production: "
            f"{root_policy_consumers!r}"
        )

    root_definitions = []
    for path in (ROOT / "src").rglob("*.rs"):
        source = path.read_text(encoding="utf-8")
        for name in ("QUEUES", "WORKER_QUEUES", "TENANT_DOMAIN_QUEUES", "DEPLOYMENT_DRIVER_QUEUES"):
            if re.search(rf"\bconst\s+{name}\b", source):
                root_definitions.append(f"{path.relative_to(ROOT)}::{name}")
    if root_definitions:
        raise LedgerError(f"root duplicates canonical queue policy: {root_definitions!r}")

    specification = json.loads(
        (ROOT / "deploy" / "configuration-spec.json").read_text(encoding="utf-8")
    )
    required = specification.get("required_environment", {})
    for entry in entries:
        variables = required.get(entry["process"])
        if not isinstance(variables, list) or "CONTROL_RELEASE_ID" not in variables:
            raise LedgerError(
                f"worker process contract missing release identity: {entry['process']}"
            )


def check_shims() -> None:
    entries = rows(
        ARCH / "rust-compatibility-shim-ledger.tsv",
        ("old_path", "replacement", "known_consumers", "class", "removal_tranche"),
    )
    old_paths = [entry["old_path"] for entry in entries]
    if len(old_paths) != len(set(old_paths)):
        raise LedgerError("compatibility shim ledger contains duplicate old paths")
    for entry in entries:
        if entry["class"] not in {"internal", "external", "binary"}:
            raise LedgerError(f"invalid compatibility class: {entry!r}")
        if "unresolved" in entry["replacement"].lower():
            raise LedgerError(f"unresolved shim replacement: {entry!r}")
def check_skeleton_nodes() -> None:
    for package in ("control-worker", "control-api", "control-driver", "control-driver-os"):
        crate = ROOT / "crates" / package
        if not (crate / "Cargo.toml").is_file() or not (crate / "src" / "lib.rs").is_file():
            raise LedgerError(f"missing documented skeleton node: {package}")


def normal_dependencies(manifest: Path) -> set[str]:
    parsed = tomllib.loads(manifest.read_text(encoding="utf-8"))
    dependencies = set(parsed.get("dependencies", {}))
    dependencies.update(parsed.get("build-dependencies", {}))
    for target in parsed.get("target", {}).values():
        dependencies.update(target.get("dependencies", {}))
        dependencies.update(target.get("build-dependencies", {}))
    return dependencies


def check_package_edges() -> None:
    applications = {"control-worker", "control-api", "control-driver"}
    foundational = {
        "control-domain",
        "control-contracts",
        "control-extraction-client",
        "control-odoo-client",
        "control-paperless-client",
        "control-persistence",
        "control-process-runtime",
    }
    workspace_nodes = applications | foundational | {"control-driver-os", "mb-control-plane"}
    for package in applications:
        dependencies = normal_dependencies(ROOT / "crates" / package / "Cargo.toml")
        # The deployment driver owns the startup/recovery persistence protocol
        # inside its application boundary; its SQL is not a dependency edge
        # back into the compatibility root. Other applications remain behind
        # control-persistence and may not depend on sqlx directly.
        forbidden_names = {"mb-control-plane", "anyhow"} | applications
        if package != "control-driver":
            forbidden_names.add("sqlx")
        forbidden = dependencies & forbidden_names
        forbidden.discard(package)
        if forbidden:
            raise LedgerError(f"{package} has forbidden normal dependencies: {sorted(forbidden)!r}")
        workspace_dependencies = dependencies & workspace_nodes
        allowed = set(foundational)
        if package == "control-driver":
            allowed.add("control-driver-os")
        if not workspace_dependencies <= allowed:
            raise LedgerError(
                f"{package} violates the exact workspace edge policy: "
                f"{sorted(workspace_dependencies)!r}"
            )
    for package in foundational | {"control-driver-os"}:
        dependencies = normal_dependencies(ROOT / "crates" / package / "Cargo.toml")
        forbidden = dependencies & (applications | {"mb-control-plane"})
        if forbidden:
            raise LedgerError(f"{package} points toward an application/root: {sorted(forbidden)!r}")


def main() -> int:
    try:
        check_migrations()
        check_imports()
        check_sql()
        check_source_tests()
        check_test_targets()
        check_worker_queues()
        check_shims()
        check_skeleton_nodes()
        check_package_edges()
    except (LedgerError, OSError, UnicodeError) as error:
        print(f"rust architecture ledger check failed: {error}", file=sys.stderr)
        return 1
    print("rust architecture ledgers match the current source tree")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
