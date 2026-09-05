#!/bin/sh
# Exercise exactly one disposable Docker topology/recovery profile.
set -eu

repository_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repository_root"

usage() {
    echo "usage: $0 --profile standalone|workspace [--workspace NAME] | --list | --self-test" >&2
    exit 2
}

list_profiles() {
    cat <<'EOF'
standalone: Docker Compose project from deploy/.env; mutates local containers, volumes, deploy/.env, and deploy/secrets/runtime
workspace: Docker Compose project mb-WORKSPACE; mutates only that registered workspace's containers, volumes, and recovery fixture
EOF
}

self_test() {
    test -x deploy/bootstrap-local-env.sh
    test -x deploy/configure-workspace.sh
    test -x tools/workspace_recovery_acceptance.py
    grep -q '^up-workspace:' Makefile
    grep -q '^workspace-recovery-test:' Makefile
    "$0" --list | grep -q '^standalone:'
    "$0" --list | grep -q '^workspace:'
    echo "Docker recovery wrapper passed self-validation"
}

profile=
workspace=
case "${1:-}" in
    --list)
        test "$#" -eq 1 || usage
        list_profiles
        exit 0
        ;;
    --self-test)
        test "$#" -eq 1 || usage
        self_test
        exit 0
        ;;
esac

while test "$#" -gt 0; do
    case "$1" in
        --profile) profile=${2:-}; shift 2 ;;
        --workspace) workspace=${2:-}; shift 2 ;;
        *) usage ;;
    esac
done

case "$profile" in
    standalone)
        test -z "$workspace" || usage
        command -v docker >/dev/null
        docker info >/dev/null
        test ! -e deploy/.env || { echo "deploy/.env already exists; use a clean disposable checkout" >&2; exit 1; }
        test ! -e deploy/secrets/runtime || { echo "deploy/secrets/runtime already exists; use a clean disposable checkout" >&2; exit 1; }
        trusted_key=${TRUSTED_COSIGN_PUBLIC_KEY:-}
        test -n "$trusted_key" && test -f "$trusted_key" || { echo "TRUSTED_COSIGN_PUBLIC_KEY must name the reviewed public key" >&2; exit 1; }
        echo "profile=standalone files=deploy/.env,deploy/secrets/runtime,deploy/secrets/release/cosign.pub"
        cleanup_local() {
            make down >/dev/null 2>&1 || :
        }
        trap cleanup_local EXIT HUP INT TERM
        ./deploy/bootstrap-local-env.sh
        install -d -m 0700 deploy/secrets/release
        install -m 0444 "$trusted_key" deploy/secrets/release/cosign.pub
        make configure
        services=$(docker compose --env-file deploy/.env -f deploy/compose.yml config --services | paste -sd, -)
        volumes=$(docker compose --env-file deploy/.env -f deploy/compose.yml config --volumes | paste -sd, -)
        echo "compose_project=deploy-local services=$services volumes=$volumes"
        make topology-secret-check
        make up
        ;;
    workspace)
        test -n "$workspace" || usage
        case "$workspace" in *[!a-z0-9-]*|"") echo "WORKSPACE must use lowercase letters, digits, and hyphens" >&2; exit 2 ;; esac
        command -v docker >/dev/null
        docker info >/dev/null
        test -d ../mb-infra || { echo "managed profile requires sibling ../mb-infra" >&2; exit 1; }
        runtime_dir=${XDG_RUNTIME_DIR:-}
        test -n "$runtime_dir" || { echo "XDG_RUNTIME_DIR is required" >&2; exit 1; }
        secret_link="$runtime_dir/makersbrain/$workspace/current"
        test -L "$secret_link" || { echo "missing exporter-owned workspace link: $secret_link" >&2; exit 1; }
        python3 tools/test_workspace_configuration.py
        workspace_environment="deploy/workspaces/$workspace/.env"
        recovery_fixture="deploy/workspaces/$workspace/recovery-acceptance.json"
        echo "profile=workspace files=$workspace_environment,$recovery_fixture"
        cleanup_workspace() {
            make down-workspace WORKSPACE="$workspace" >/dev/null 2>&1 || :
        }
        trap cleanup_workspace EXIT HUP INT TERM
        make workspace-config WORKSPACE="$workspace"
        services=$(docker compose --project-name "mb-$workspace" --env-file "$workspace_environment" -f deploy/compose.yml -f deploy/compose.cloudflare.yml -f deploy/compose.workspace.yml config --services | paste -sd, -)
        volumes=$(docker compose --project-name "mb-$workspace" --env-file "$workspace_environment" -f deploy/compose.yml -f deploy/compose.cloudflare.yml -f deploy/compose.workspace.yml config --volumes | paste -sd, -)
        echo "compose_project=mb-$workspace services=$services volumes=$volumes"
        make up-workspace WORKSPACE="$workspace"
        make workspace-recovery-test WORKSPACE="$workspace"
        ;;
    *) usage ;;
esac
