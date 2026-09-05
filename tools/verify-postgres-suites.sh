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
    case "$CONTROL_TEST_DATABASE_URL" in
        postgres://*/*|postgresql://*/*) ;;
        *) echo "CONTROL_TEST_DATABASE_URL must be a PostgreSQL URL" >&2; exit 2 ;;
    esac
    case "$CONTROL_TEST_ADMIN_URL" in
        postgres://*/*|postgresql://*/*) ;;
        *) echo "CONTROL_TEST_ADMIN_URL must be a PostgreSQL URL" >&2; exit 2 ;;
    esac
    case "$CONTROL_TEST_DATABASE_URL$CONTROL_TEST_ADMIN_URL" in
        *[[:space:]]*|*'#'*|*'?'*) echo "PostgreSQL URLs must not contain whitespace, queries, or fragments" >&2; exit 2 ;;
    esac
fi

tab=$(printf '\t')
selected=0
has_schema_epoch=0
has_startup_publication=0
has_postgres=0
scheduled_targets=
scheduled=0

run_postgres_target() {
    test_name=$1
    scheduled_targets="${scheduled_targets}${scheduled_targets:+ }$test_name"
    scheduled=$((scheduled + 1))
    if [ "$mode" = list ]; then
        echo "cargo test --locked --manifest-path Cargo.toml --test $test_name -- --ignored --test-threads=1"
    elif [ "$mode" = run ]; then
        cargo test --locked --manifest-path Cargo.toml --test "$test_name" -- --ignored --test-threads=1
    fi
}

startup_publication_tests='staged_startup_publication_is_paged_cursor_fenced_and_observed
seal_rejects_post_admission_workshops_and_expiry_reconciles_prior
admitted_but_unstarted_publication_reconciles_without_filesystem_evidence
interrupted_loaded_candidate_reconciles_forward_without_replay
startup_publication_ledgers_are_function_only'
startup_publication_test_count=0
isolated_databases=

cleanup_startup_databases() {
    [ "$mode" = run ] || return 0
    for database in $isolated_databases; do
        dropdb --if-exists --force --maintenance-db="$CONTROL_TEST_ADMIN_URL" "$database" >/dev/null 2>&1 || true
    done
}

if [ "$mode" = run ]; then
    trap cleanup_startup_databases EXIT
    trap 'exit 1' HUP INT TERM
fi

startup_database_url() {
    database=$1
    printf '%s/%s\n' "${CONTROL_TEST_ADMIN_URL%/*}" "$database"
}

run_startup_publication_target() {
    scheduled_targets="${scheduled_targets}${scheduled_targets:+ }startup_publication"
    scheduled=$((scheduled + 1))
    index=0
    for test_name in $startup_publication_tests; do
        index=$((index + 1))
        startup_publication_test_count=$((startup_publication_test_count + 1))
        awk -v target="$test_name" '
            /^#\[ignore = / { ignored = 1; next }
            /^async fn / {
                if ($0 == "async fn " target "() {" && ignored == 1) found++
                ignored = 0
                next
            }
            !/^#\[/ && !/^[[:space:]]*$/ { ignored = 0 }
            END { exit found == 1 ? 0 : 1 }
        ' tests/startup_publication.rs || {
            echo "missing unique ignored startup_publication test: $test_name" >&2
            exit 1
        }
        database="mb_startup_publication_0${index}_$$"
        case "$database" in
            *[!a-z0-9_]*) echo "unsafe startup publication database name: $database" >&2; exit 1 ;;
        esac
        if [ "$mode" = list ]; then
            echo "dropdb --if-exists --force --maintenance-db=\"\$CONTROL_TEST_ADMIN_URL\" $database"
            echo "createdb --maintenance-db=\"\$CONTROL_TEST_ADMIN_URL\" $database"
            echo "CONTROL_TEST_DATABASE_URL=\"\${CONTROL_TEST_ADMIN_URL%/*}/$database\" cargo test --locked --manifest-path Cargo.toml --test startup_publication $test_name -- --ignored --exact --test-threads=1"
            echo "dropdb --if-exists --force --maintenance-db=\"\$CONTROL_TEST_ADMIN_URL\" $database"
        elif [ "$mode" = run ]; then
            isolated_databases="${isolated_databases}${isolated_databases:+ }$database"
            dropdb --if-exists --force --maintenance-db="$CONTROL_TEST_ADMIN_URL" "$database" >/dev/null
            createdb --maintenance-db="$CONTROL_TEST_ADMIN_URL" "$database"
            isolated_url=$(startup_database_url "$database")
            case "$isolated_url" in
                postgres://*/*|postgresql://*/*) ;;
                *) echo "failed to construct a safe startup publication database URL" >&2; exit 2 ;;
            esac
            case "$isolated_url" in
                *[[:space:]]*|*'#'*) echo "constructed startup publication URL is unsafe" >&2; exit 2 ;;
            esac
            CONTROL_TEST_DATABASE_URL="$isolated_url" cargo test --locked --manifest-path Cargo.toml --test startup_publication "$test_name" -- --ignored --exact --test-threads=1
            dropdb --if-exists --force --maintenance-db="$CONTROL_TEST_ADMIN_URL" "$database" >/dev/null
        fi
    done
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
    case "$test_name" in
        postgres) has_postgres=$((has_postgres + 1)) ;;
        schema_epoch) has_schema_epoch=$((has_schema_epoch + 1)) ;;
        startup_publication) has_startup_publication=$((has_startup_publication + 1)) ;;
    esac
    selected=$((selected + 1))
done < "$ledger"

[ "$has_schema_epoch" -eq 1 ] || {
    echo "$ledger: expected exactly one schema_epoch PostgreSQL target" >&2
    exit 1
}
[ "$has_postgres" -eq 1 ] || {
    echo "$ledger: expected exactly one postgres PostgreSQL target" >&2
    exit 1
}
[ "$has_startup_publication" -eq 1 ] || {
    echo "$ledger: expected exactly one startup_publication PostgreSQL target" >&2
    exit 1
}

[ "$selected" -gt 0 ] || {
    echo "$ledger: no PostgreSQL integration targets selected" >&2
    exit 1
}

# The ledger is deliberately path-sorted for mechanical ownership checks, not
# execution ordered. Establish the shared schema and runtime roles first. Each
# startup-publication case then gets a fresh database because its global route
# publication state is intentionally one-shot. Remaining package-owned targets
# share control_test only after the root suite reserves registry versions.
run_postgres_target schema_epoch
run_postgres_target postgres
run_startup_publication_target

while IFS="$tab" read -r target destination tranche kind source_inspection; do
    case "$target" in
        ""|'#'*|target) continue ;;
    esac
    case "$kind" in
        postgres|postgres-*) ;;
        *) continue ;;
    esac
    test_name=${target#tests/}
    test_name=${test_name%.rs}
    case "$test_name" in
        schema_epoch|startup_publication|postgres) continue ;;
        *) run_postgres_target "$test_name" ;;
    esac
done < "$ledger"

case "$scheduled_targets" in
    "schema_epoch postgres startup_publication"|"schema_epoch postgres startup_publication "*) ;;
    *)
        echo "PostgreSQL targets must start with schema_epoch, postgres, then isolated startup_publication: $scheduled_targets" >&2
        exit 1
        ;;
esac
[ "$startup_publication_test_count" -eq 5 ] || {
    echo "expected exactly five isolated startup_publication tests" >&2
    exit 1
}
[ "$scheduled" -eq "$selected" ] || {
    echo "PostgreSQL target schedule is incomplete or duplicated: selected=$selected scheduled=$scheduled" >&2
    exit 1
}

# Package-owned persistence tests are added as SQL workflows leave the root
# integration targets. Run every ignored library test after the root PostgreSQL
# target has installed the shared runtime roles and migrated control_test.
if [ "$mode" = list ]; then
    echo "cargo test --locked --manifest-path Cargo.toml --package control-persistence --lib -- --ignored --test-threads=1"
    echo "cargo test --locked --manifest-path Cargo.toml --package control-persistence --test driver_adapters_postgres -- --ignored --test-threads=1"
elif [ "$mode" = run ]; then
    cargo test --locked --manifest-path Cargo.toml --package control-persistence --lib -- --ignored --test-threads=1
    cargo test --locked --manifest-path Cargo.toml --package control-persistence --test driver_adapters_postgres -- --ignored --test-threads=1
fi

run_lib_gate() {
    filter=$1
    if [ "$mode" = list ]; then
        echo "cargo test --locked --manifest-path Cargo.toml --lib $filter -- --ignored --test-threads=1"
    elif [ "$mode" = run ]; then
        cargo test --locked --manifest-path Cargo.toml --lib "$filter" -- --ignored --test-threads=1
    fi
}

isolated_lib_gate_count=0
run_isolated_lib_gate() {
    filter=$1
    database=$2
    case "$database" in
        *[!a-z0-9_]*) echo "unsafe isolated library gate database name: $database" >&2; exit 1 ;;
    esac
    isolated_lib_gate_count=$((isolated_lib_gate_count + 1))
    if [ "$mode" = list ]; then
        echo "dropdb --if-exists --force --maintenance-db=\"\$CONTROL_TEST_ADMIN_URL\" $database"
        echo "createdb --maintenance-db=\"\$CONTROL_TEST_ADMIN_URL\" $database"
        echo "CONTROL_TEST_DATABASE_URL=\"\${CONTROL_TEST_ADMIN_URL%/*}/$database\" cargo test --locked --manifest-path Cargo.toml --lib $filter -- --ignored --test-threads=1"
        echo "dropdb --if-exists --force --maintenance-db=\"\$CONTROL_TEST_ADMIN_URL\" $database"
    elif [ "$mode" = run ]; then
        isolated_databases="${isolated_databases}${isolated_databases:+ }$database"
        dropdb --if-exists --force --maintenance-db="$CONTROL_TEST_ADMIN_URL" "$database" >/dev/null
        createdb --maintenance-db="$CONTROL_TEST_ADMIN_URL" "$database"
        isolated_url=$(startup_database_url "$database")
        CONTROL_TEST_DATABASE_URL="$isolated_url" cargo test --locked --manifest-path Cargo.toml --lib "$filter" -- --ignored --test-threads=1
        dropdb --if-exists --force --maintenance-db="$CONTROL_TEST_ADMIN_URL" "$database" >/dev/null
    fi
}

# Workshop admission correctly observes global fleet-release fencing. Keep this
# route-level gate independent of active fleet fixtures retained by prior suites.
run_isolated_lib_gate api::routes::tests::actual_ "mb_root_actual_$$"
run_lib_gate docker_driver::
run_lib_gate backup_scheduler::
run_lib_gate workers::privacy::

[ "$isolated_lib_gate_count" -eq 1 ] || {
    echo "expected exactly one isolated root library gate" >&2
    exit 1
}

if [ "$mode" = list ]; then
    echo "sh tools/test-role-matrix.sh"
elif [ "$mode" = run ]; then
    sh tools/test-role-matrix.sh
else
    sh -n tools/test-role-matrix.sh
    sh -n tools/verify-postgres-suites.sh
    echo "PostgreSQL suite ledger and wrapper passed self-validation ($selected targets; order: $scheduled_targets)"
fi
