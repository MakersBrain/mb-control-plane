#!/bin/sh
# Run every PostgreSQL-backed test (the #[ignore]d ones) against a disposable cluster.
#
#   CONTROL_TEST_DATABASE_URL=postgres://control:control@127.0.0.1:5432/control_test \
#   CONTROL_TEST_ADMIN_URL=postgres://control:control@127.0.0.1:5432/postgres \
#   tools/verify-postgres-suites.sh
#
# control-worker's bridge_compatibility lane is left out: it needs a running
# Odoo bridge and fails on purpose without one, so CI runs it in its own job.
set -eu
cd "$(dirname "$0")/.."
: "${CONTROL_TEST_DATABASE_URL:?CONTROL_TEST_DATABASE_URL is required}"
: "${CONTROL_TEST_ADMIN_URL:?CONTROL_TEST_ADMIN_URL is required}"

worker_tests=
for test_file in crates/control-worker/tests/*.rs; do
	test_name=$(basename "$test_file" .rs)
	[ "$test_name" = bridge_compatibility ] || worker_tests="$worker_tests --test $test_name"
done

status=0
cargo test --workspace --exclude control-worker --all-features --locked --no-fail-fast \
	-- --ignored --test-threads=1 "$@" || status=$?
# shellcheck disable=SC2086 # one word per --test flag
cargo test --package control-worker --all-features --locked --no-fail-fast --lib $worker_tests \
	-- --ignored --test-threads=1 "$@" || status=$?
exit "$status"
