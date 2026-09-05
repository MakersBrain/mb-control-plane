#!/bin/sh
# Run every PostgreSQL integration target in the R0 ledger and the existing CI lib gates.
set -eu

repository_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repository_root"

ledger=docs/architecture/rust-test-target-ledger.tsv
mode=run

usage() {
    echo "usage: $0 [--list|--self-test]" >&2
    exit 2
}

case "${1:-}" in
    "") ;;
    --list) mode=list ;;
    --self-test) mode=self-test ;;
    *) usage ;;
esac
[ "$#" -le 1 ] || usage

if [ "$mode" = run ]; then
    [ -n "${CONTROL_TEST_DATABASE_URL:-}" ] || {
        echo "CONTROL_TEST_DATABASE_URL is required" >&2
        exit 2
    }
    [ -n "${CONTROL_TEST_ADMIN_URL:-}" ] || {
        echo "CONTROL_TEST_ADMIN_URL is required" >&2
        exit 2
    }
fi

tab=$(printf '\t')
selected=0
deferred_postgres=

run_postgres_target() {
    test_name=$1
    if [ "$mode" = list ]; then
        echo "cargo test --locked --manifest-path Cargo.toml --test $test_name -- --ignored --test-threads=1"
    elif [ "$mode" = run ]; then
        cargo test --locked --manifest-path Cargo.toml --test "$test_name" -- --ignored --test-threads=1
    fi
}

while IFS="$tab" read -r target destination tranche kind source_inspection; do
    case "$target" in
        ""|'#'*) continue ;;
        target)
            [ "$destination" = destination ] || {
                echo "$ledger: malformed header" >&2
                exit 1
            }
            continue
            ;;
    esac
    case "$kind" in
        postgres|postgres-*) ;;
        *) continue ;;
    esac
    case "$target" in
        tests/*.rs) ;;
        *)
            echo "$ledger: unsafe PostgreSQL target path: $target" >&2
            exit 1
            ;;
    esac
    [ -f "$target" ] || {
        echo "$ledger: missing PostgreSQL target: $target" >&2
        exit 1
    }
    test_name=${target#tests/}
    test_name=${test_name%.rs}
    case "$test_name" in
        *[!A-Za-z0-9_]*)
            echo "$ledger: unsafe Cargo test target: $test_name" >&2
            exit 1
            ;;
    esac
    selected=$((selected + 1))
    case "$test_name" in
        postgres)
            deferred_postgres=postgres
            ;;
        schema_epoch)
            run_postgres_target schema_epoch
            [ -z "$deferred_postgres" ] || {
                run_postgres_target "$deferred_postgres"
                deferred_postgres=
            }
            ;;
        *) run_postgres_target "$test_name" ;;
    esac
done < "$ledger"

[ -z "$deferred_postgres" ] || {
    echo "$ledger: schema_epoch must follow postgres so the wrapper can run schema isolation first" >&2
    exit 1
}

[ "$selected" -gt 0 ] || {
    echo "$ledger: no PostgreSQL integration targets selected" >&2
    exit 1
}

# Package-owned persistence tests are added as SQL workflows leave the root
# integration targets. Run every ignored library test after the root PostgreSQL
# target has installed the shared runtime roles and migrated control_test.
if [ "$mode" = list ]; then
    echo "cargo test --locked --manifest-path Cargo.toml --package control-persistence --lib -- --ignored --test-threads=1"
elif [ "$mode" = run ]; then
    cargo test --locked --manifest-path Cargo.toml --package control-persistence --lib -- --ignored --test-threads=1
fi

run_lib_gate() {
    filter=$1
    if [ "$mode" = list ]; then
        echo "cargo test --locked --manifest-path Cargo.toml --lib $filter -- --ignored --test-threads=1"
    elif [ "$mode" = run ]; then
        cargo test --locked --manifest-path Cargo.toml --lib "$filter" -- --ignored --test-threads=1
    fi
}

run_lib_gate api::routes::tests::actual_
run_lib_gate docker_driver::
run_lib_gate backup_scheduler::
run_lib_gate workers::privacy::

if [ "$mode" = list ]; then
    echo "sh tools/test-role-matrix.sh"
elif [ "$mode" = run ]; then
    sh tools/test-role-matrix.sh
else
    sh -n tools/test-role-matrix.sh
    sh -n tools/verify-postgres-suites.sh
    echo "PostgreSQL suite ledger and wrapper passed self-validation ($selected targets)"
fi
