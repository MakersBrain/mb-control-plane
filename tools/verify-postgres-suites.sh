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

scheduled_target_identity() {
    test_name=$1
    package=${2:-}
    if [ -n "$package" ]; then
        printf '%s::%s\n' "$package" "$test_name"
    else
        printf '%s\n' "$test_name"
    fi
}

is_root_special_target() {
    [ "$1" = "tests/$2.rs" ]
}

runtime_roles_are_absent() {
    [ -z "$1" ]
}

acquire_suite_lock() {
    flock -n -x "$1"
}

run_postgres_target() {
    test_name=$1
    package=${2:-}
    identity=$(scheduled_target_identity "$test_name" "$package")
    scheduled_targets="${scheduled_targets}${scheduled_targets:+ }$identity"
    scheduled=$((scheduled + 1))
    if [ "$mode" = list ]; then
        if [ -n "$package" ]; then
            echo "cargo test --locked --manifest-path Cargo.toml --package $package --test $test_name -- --ignored --test-threads=1"
        else
            echo "cargo test --locked --manifest-path Cargo.toml --test $test_name -- --ignored --test-threads=1"
        fi
    elif [ "$mode" = run ]; then
        if [ -n "$package" ]; then
            cargo test --locked --manifest-path Cargo.toml --package "$package" --test "$test_name" -- --ignored --test-threads=1
        else
            cargo test --locked --manifest-path Cargo.toml --test "$test_name" -- --ignored --test-threads=1
        fi
    fi
}

if [ "$mode" = self-test ]; then
    command -v flock >/dev/null 2>&1 || {
        echo "required PostgreSQL suite tool is unavailable: flock" >&2
        exit 2
    }
    self_test_lock="${TMPDIR:-/tmp}/mb-control-plane-postgres-suites-self-test.$$"
    exec 8>"$self_test_lock"
    acquire_suite_lock 8 || {
        echo "PostgreSQL suite lock acquisition self-test failed" >&2
        exit 1
    }
    if sh -c 'exec 7>"$1"; flock -n -x 7' sh "$self_test_lock"; then
        echo "PostgreSQL suite lock contention self-test failed" >&2
        exit 1
    fi
    rm -f "$self_test_lock"
    for fixture_name in postgres schema_epoch startup_publication; do
        fixture_root="tests/$fixture_name.rs"
        fixture_package="crates/control-api/tests/$fixture_name.rs"
        root_identity=$(scheduled_target_identity "$fixture_name" "")
        package_identity=$(scheduled_target_identity "$fixture_name" control-api)
        [ "$root_identity" = "$fixture_name" ] || {
            echo "root PostgreSQL target identity self-test failed: $fixture_name" >&2
            exit 1
        }
        [ "$package_identity" = "control-api::$fixture_name" ] || {
            echo "package PostgreSQL target identity self-test failed: $fixture_name" >&2
            exit 1
        }
        [ "$root_identity" != "$package_identity" ] || {
            echo "duplicate PostgreSQL basenames collide across packages: $fixture_name" >&2
            exit 1
        }
        is_root_special_target "$fixture_root" "$fixture_name" || {
            echo "root special PostgreSQL target self-test failed: $fixture_name" >&2
            exit 1
        }
        if is_root_special_target "$fixture_package" "$fixture_name"; then
            echo "package-local PostgreSQL target was mistaken for the root special target: $fixture_name" >&2
            exit 1
        fi
    done
    runtime_roles_are_absent "" || {
        echo "empty runtime-role preflight self-test failed" >&2
        exit 1
    }
    if runtime_roles_are_absent control_api; then
        echo "existing runtime-role preflight self-test failed" >&2
        exit 1
    fi
fi

if [ "$mode" = run ]; then
    for required_tool in flock psql createdb dropdb; do
        command -v "$required_tool" >/dev/null 2>&1 || {
            echo "required PostgreSQL suite tool is unavailable: $required_tool" >&2
            exit 2
        }
    done
    suite_lock="${TMPDIR:-/tmp}/mb-control-plane-postgres-suites.lock"
    exec 9>"$suite_lock"
    acquire_suite_lock 9 || {
        echo "another PostgreSQL suite wrapper already holds $suite_lock" >&2
        exit 1
    }
    existing_runtime_roles=$(psql -X -A -t -q -v ON_ERROR_STOP=1 "$CONTROL_TEST_ADMIN_URL" -c "select string_agg(rolname,',' order by rolname) from pg_roles where rolname in ('control_api','control_tenant_api','control_backup_scheduler','control_driver_ledger','control_email_worker','control_inventory_worker','control_invoice_worker','control_lifecycle_worker','control_membership_worker','control_provisioning_worker','control_reconciliation_worker','control_release_worker','control_privacy_worker')")
    runtime_roles_are_absent "$existing_runtime_roles" || {
        echo "PostgreSQL test cluster is not fresh; runtime roles already exist: $existing_runtime_roles" >&2
        exit 1
    }
fi

startup_publication_tests='staged_startup_publication_is_paged_cursor_fenced_and_observed
seal_rejects_post_admission_workshops_and_expiry_reconciles_prior
admitted_but_unstarted_publication_reconciles_without_filesystem_evidence
interrupted_loaded_candidate_reconciles_forward_without_replay
startup_publication_ledgers_are_function_only'
startup_publication_test_count=0
isolated_databases=
shared_suite_database="mb_postgres_suite_$$"
shared_suite_database_count=0

cleanup_isolated_databases() {
    [ "$mode" = run ] || return 0
    for database in $isolated_databases; do
        dropdb --if-exists --force --maintenance-db="$CONTROL_TEST_ADMIN_URL" "$database" >/dev/null 2>&1 || true
    done
}

if [ "$mode" = run ]; then
    trap cleanup_isolated_databases EXIT
    trap 'exit 1' HUP INT TERM
fi

isolated_database_url() {
    database=$1
    printf '%s/%s\n' "${CONTROL_TEST_ADMIN_URL%/*}" "$database"
}

prepare_shared_suite_database() {
    database=$shared_suite_database
    case "$database" in
        *[!a-z0-9_]*) echo "unsafe shared PostgreSQL suite database name: $database" >&2; exit 1 ;;
    esac
    grep -Fq 'std::env::var("CONTROL_TEST_DATABASE_URL")' tests/postgres.rs || {
        echo "tests/postgres.rs must consume CONTROL_TEST_DATABASE_URL" >&2
        exit 1
    }
    shared_suite_database_count=$((shared_suite_database_count + 1))
    if [ "$mode" = list ]; then
        echo "dropdb --if-exists --force --maintenance-db=\"\$CONTROL_TEST_ADMIN_URL\" $database"
        echo "createdb --maintenance-db=\"\$CONTROL_TEST_ADMIN_URL\" $database"
        echo "export CONTROL_TEST_DATABASE_URL=\"\${CONTROL_TEST_ADMIN_URL%/*}/$database\""
    elif [ "$mode" = run ]; then
        isolated_databases="${isolated_databases}${isolated_databases:+ }$database"
        dropdb --if-exists --force --maintenance-db="$CONTROL_TEST_ADMIN_URL" "$database" >/dev/null
        createdb --maintenance-db="$CONTROL_TEST_ADMIN_URL" "$database"
        isolated_url=$(isolated_database_url "$database")
        case "$isolated_url" in
            postgres://*/*|postgresql://*/*) ;;
            *) echo "failed to construct a safe shared PostgreSQL suite database URL" >&2; exit 2 ;;
        esac
        case "$isolated_url" in
            *[[:space:]]*|*'#'*|*'?'*) echo "constructed shared PostgreSQL suite URL is unsafe" >&2; exit 2 ;;
        esac
        CONTROL_TEST_DATABASE_URL=$isolated_url
        export CONTROL_TEST_DATABASE_URL
    fi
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
            isolated_url=$(isolated_database_url "$database")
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
        crates/*/tests/*.rs)
            [ "$target" = "crates/$destination/tests/${target##*/}" ] || {
                echo "$ledger: package PostgreSQL target destination mismatch: $target" >&2
                exit 1
            }
            ;;
        *)
            echo "$ledger: unsafe PostgreSQL target path: $target" >&2
            exit 1
            ;;
    esac
    [ -f "$target" ] || {
        echo "$ledger: missing PostgreSQL target: $target" >&2
        exit 1
    }
    test_name=${target##*/}
    test_name=${test_name%.rs}
    case "$test_name" in
        *[!A-Za-z0-9_]*)
            echo "$ledger: unsafe Cargo test target: $test_name" >&2
            exit 1
            ;;
    esac
    if is_root_special_target "$target" postgres; then
        has_postgres=$((has_postgres + 1))
    elif is_root_special_target "$target" schema_epoch; then
        has_schema_epoch=$((has_schema_epoch + 1))
    elif is_root_special_target "$target" startup_publication; then
        has_startup_publication=$((has_startup_publication + 1))
    fi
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
# execution ordered. Schema-epoch tests create their own UUID-named databases
# from CONTROL_TEST_ADMIN_URL and never consume CONTROL_TEST_DATABASE_URL. The
# root PostgreSQL target is the first consumer of that variable, so give it and
# all later shared targets one fresh run-scoped database. This keeps the caller's
# control_test untouched while preserving the canonical registry initialized by
# the root suite. Startup-publication remains isolated per one-shot test case.
prepare_shared_suite_database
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
    if is_root_special_target "$target" schema_epoch \
        || is_root_special_target "$target" startup_publication \
        || is_root_special_target "$target" postgres; then
        continue
    fi
    test_name=${target##*/}
    test_name=${test_name%.rs}
    case "$target" in
        crates/*/tests/*.rs) run_postgres_target "$test_name" "$destination" ;;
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
[ "$shared_suite_database_count" -eq 1 ] || {
    echo "expected exactly one run-scoped shared PostgreSQL suite database" >&2
    exit 1
}
[ "$scheduled" -eq "$selected" ] || {
    echo "PostgreSQL target schedule is incomplete or duplicated: selected=$selected scheduled=$scheduled" >&2
    exit 1
}

# Package-owned persistence tests are added as SQL workflows leave the root
# integration targets. Run every ignored library test after the root PostgreSQL
# target has installed the shared runtime roles and migrated control_test.
worker_release_tests='preflight_and_failure_require_the_exact_live_worker_lease
fleet_activation_fences_every_durable_boundary_and_rolls_back_dual_cas'
worker_release_test_count=0
worker_release_skip_one=
worker_release_skip_two=

migrate_isolated_database() {
    isolated_url=$1
    for migration in migrations/[0-9][0-9][0-9][0-9]_*.sql; do
        psql -X -q -v ON_ERROR_STOP=1 "$isolated_url" -f "$migration" >/dev/null
    done
}

run_isolated_worker_release_tests() {
    index=0
    for test_name in $worker_release_tests; do
        index=$((index + 1))
        worker_release_test_count=$((worker_release_test_count + 1))
        awk -v target="$test_name" '
            /^[[:space:]]*#\[ignore = / { ignored = 1; next }
            /^[[:space:]]*async fn / {
                line = $0
                sub(/^[[:space:]]*/, "", line)
                if (line == "async fn " target "() {" && ignored == 1) found++
                ignored = 0
                next
            }
            !/^[[:space:]]*#\[/ && !/^[[:space:]]*$/ { ignored = 0 }
            END { exit found == 1 ? 0 : 1 }
        ' crates/control-persistence/src/worker_release.rs || {
            echo "missing unique ignored worker_release test: $test_name" >&2
            exit 1
        }
        database="mb_worker_release_0${index}_$$"
        case "$database" in
            *[!a-z0-9_]*) echo "unsafe worker release database name: $database" >&2; exit 1 ;;
        esac
        qualified="worker_release::tests::$test_name"
        case "$index" in
            1) worker_release_skip_one=$qualified ;;
            2) worker_release_skip_two=$qualified ;;
        esac
        if [ "$mode" = list ]; then
            echo "dropdb --if-exists --force --maintenance-db=\"\$CONTROL_TEST_ADMIN_URL\" $database"
            echo "createdb --maintenance-db=\"\$CONTROL_TEST_ADMIN_URL\" $database"
            echo "for migration in migrations/[0-9][0-9][0-9][0-9]_*.sql; do psql -X -q -v ON_ERROR_STOP=1 \"\${CONTROL_TEST_ADMIN_URL%/*}/$database\" -f \"\$migration\" >/dev/null; done"
            echo "CONTROL_TEST_DATABASE_URL=\"\${CONTROL_TEST_ADMIN_URL%/*}/$database\" cargo test --locked --manifest-path Cargo.toml --package control-persistence --lib $qualified -- --ignored --exact --test-threads=1"
            echo "dropdb --if-exists --force --maintenance-db=\"\$CONTROL_TEST_ADMIN_URL\" $database"
        elif [ "$mode" = run ]; then
            isolated_databases="${isolated_databases}${isolated_databases:+ }$database"
            dropdb --if-exists --force --maintenance-db="$CONTROL_TEST_ADMIN_URL" "$database" >/dev/null
            createdb --maintenance-db="$CONTROL_TEST_ADMIN_URL" "$database"
            isolated_url=$(isolated_database_url "$database")
            migrate_isolated_database "$isolated_url"
            CONTROL_TEST_DATABASE_URL="$isolated_url" cargo test --locked --manifest-path Cargo.toml --package control-persistence --lib "$qualified" -- --ignored --exact --test-threads=1
            dropdb --if-exists --force --maintenance-db="$CONTROL_TEST_ADMIN_URL" "$database" >/dev/null
        fi
    done
}

run_isolated_worker_release_tests

[ "$worker_release_test_count" -eq 2 ] || {
    echo "expected exactly two isolated worker_release tests" >&2
    exit 1
}

worker_release_source_ignored_count=$(grep -c '^[[:space:]]*#\[ignore = ' crates/control-persistence/src/worker_release.rs)
[ "$worker_release_source_ignored_count" -eq "$worker_release_test_count" ] || {
    echo "worker_release ignored-test schedule is incomplete: source=$worker_release_source_ignored_count scheduled=$worker_release_test_count" >&2
    exit 1
}

if [ "$mode" = list ]; then
    echo "cargo test --locked --manifest-path Cargo.toml --package control-persistence --lib -- --ignored --test-threads=1 --skip $worker_release_skip_one --skip $worker_release_skip_two"
elif [ "$mode" = run ]; then
    cargo test --locked --manifest-path Cargo.toml --package control-persistence --lib -- --ignored --test-threads=1 --skip "$worker_release_skip_one" --skip "$worker_release_skip_two"
fi

run_lib_gate() {
    filter=$1
    if [ "$mode" = list ]; then
        echo "cargo test --locked --manifest-path Cargo.toml --lib $filter -- --ignored --test-threads=1"
    elif [ "$mode" = run ]; then
        cargo test --locked --manifest-path Cargo.toml --lib "$filter" -- --ignored --test-threads=1
    fi
}

run_package_lib_gate() {
    package=$1
    if [ "$mode" = list ]; then
        echo "cargo test --locked --manifest-path Cargo.toml --package $package --lib -- --ignored --test-threads=1"
    elif [ "$mode" = run ]; then
        cargo test --locked --manifest-path Cargo.toml --package "$package" --lib -- --ignored --test-threads=1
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
        isolated_url=$(isolated_database_url "$database")
        CONTROL_TEST_DATABASE_URL="$isolated_url" cargo test --locked --manifest-path Cargo.toml --lib "$filter" -- --ignored --test-threads=1
        dropdb --if-exists --force --maintenance-db="$CONTROL_TEST_ADMIN_URL" "$database" >/dev/null
    fi
}

# Workshop admission correctly observes global fleet-release fencing. Keep this
# route-level gate independent of active fleet fixtures retained by prior suites.
run_isolated_lib_gate api::routes::tests::actual_ "mb_root_actual_$$"
run_package_lib_gate control-driver
run_lib_gate backup_scheduler::
run_lib_gate workers::privacy::

[ "$isolated_lib_gate_count" -eq 1 ] || {
    echo "expected exactly one isolated root library gate" >&2
    exit 1
}

if [ "$mode" = list ]; then
    echo "sh tools/test-role-matrix.sh"
    echo "dropdb --if-exists --force --maintenance-db=\"\$CONTROL_TEST_ADMIN_URL\" $shared_suite_database"
elif [ "$mode" = run ]; then
    sh tools/test-role-matrix.sh
else
    sh -n tools/test-role-matrix.sh
    sh -n tools/verify-postgres-suites.sh
    echo "PostgreSQL suite ledger and wrapper passed self-validation ($selected targets; order: $scheduled_targets)"
fi
