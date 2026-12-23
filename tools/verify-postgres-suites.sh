#!/bin/sh
# Run every PostgreSQL-backed test (the #[ignore]d ones) against a disposable cluster.
#
#   CONTROL_TEST_DATABASE_URL=postgres://control:control@127.0.0.1:5432/control_test \
#   CONTROL_TEST_ADMIN_URL=postgres://control:control@127.0.0.1:5432/postgres \
#   tools/verify-postgres-suites.sh
#
# The Odoo bridge tests in control-worker skip themselves unless MB_ODOO_BASE_URL is set.
set -eu
cd "$(dirname "$0")/.."
: "${CONTROL_TEST_DATABASE_URL:?CONTROL_TEST_DATABASE_URL is required}"
: "${CONTROL_TEST_ADMIN_URL:?CONTROL_TEST_ADMIN_URL is required}"
exec cargo test --workspace --all-features --locked --no-fail-fast -- --ignored --test-threads=1 "$@"
