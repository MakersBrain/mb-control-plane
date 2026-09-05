#!/bin/sh
# Reproduce the Rust architecture and workspace-governance gates from one entrypoint.
set -eu

repository_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repository_root"

usage() {
    echo "usage: $0 [--self-test]" >&2
    exit 2
}

case "${1:-}" in
    "") ;;
    --self-test)
        [ "$#" -eq 1 ] || usage
        sh -n tools/verify-rust-architecture.sh
        sh -n tools/verify-postgres-suites.sh
        python3 tools/check_rust_architecture_ledgers.py
        python3 -m unittest tools/test_check_rust_architecture_ledgers.py
        python3 tools/check_rust_durable_error_classifiers.py
        python3 -m unittest tools/test_check_rust_durable_error_classifiers.py
        python3 -m unittest tools/test_check_rust_source_scans.py
        python3 tools/check_rust_unsafe_authority.py
        python3 -m unittest tools/test_check_rust_unsafe_authority.py
        python3 tools/check_rust_cli_compatibility.py --metadata-only
        python3 -m unittest tools/test_check_rust_cli_compatibility.py
        python3 tools/check_rust_compatibility_artifacts.py --manifest-only
        python3 -m unittest tools/test_check_rust_compatibility_artifacts.py
        tools/verify-postgres-suites.sh --self-test
        echo "Rust architecture verification scripts passed self-validation"
        exit 0
        ;;
    *) usage ;;
esac

[ "$#" -eq 0 ] || usage

cargo fmt --all -- --check
python3 tools/check_control_domain_edges.py
python3 tools/check_rust_source_scans.py
python3 -m unittest tools/test_check_rust_source_scans.py
python3 tools/check_rust_unsafe_authority.py
python3 -m unittest tools/test_check_rust_unsafe_authority.py
python3 tools/check_rust_cli_compatibility.py
python3 -m unittest tools/test_check_rust_cli_compatibility.py
python3 tools/check_rust_compatibility_artifacts.py
python3 -m unittest tools/test_check_rust_compatibility_artifacts.py
python3 tools/check_rust_architecture_ledgers.py
python3 -m unittest tools/test_check_rust_architecture_ledgers.py
python3 tools/check_rust_durable_error_classifiers.py
python3 -m unittest tools/test_check_rust_durable_error_classifiers.py
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo build --workspace --all-targets --all-features --locked --release
cargo test --workspace --all-features --locked -- --test-threads=1
cargo test --doc --workspace --all-features --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps --locked
git diff --check

echo "Rust architecture and workspace-governance verification passed"
