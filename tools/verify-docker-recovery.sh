#!/bin/sh
# Exercise exactly one disposable Docker topology/recovery profile.
set -eu

repository_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repository_root"

usage() {
    echo "usage: $0 --profile standalone|standalone-disposable|workspace [--workspace NAME] [--run-id ID] [--render-only] | --list | --self-test" >&2
    exit 2
}

list_profiles() {
    cat <<'EOF'
standalone: Docker Compose project from deploy/.env; mutates local containers, volumes, deploy/.env, and deploy/secrets/runtime
standalone-disposable: mutates only a uniquely named Compose project, containers, volumes, networks, build images, ports, and temporary configuration; cleans them on exit
workspace: Docker Compose project mb-WORKSPACE; mutates only that registered workspace's containers, volumes, and recovery fixture
EOF
}

self_test() {
    test -x deploy/bootstrap-local-env.sh
    test -x deploy/configure-workspace.sh
    test -x tools/workspace_recovery_acceptance.py
    test -x tools/validate_disposable_compose.py
    test -f deploy/compose.disposable.yml
    grep -q '^up-workspace:' Makefile
    grep -q '^workspace-recovery-test:' Makefile
    "$0" --list | grep -q '^standalone:'
    "$0" --list | grep -q '^standalone-disposable:'
    "$0" --list | grep -q '^workspace:'
    echo "Docker recovery wrapper passed self-validation"
}

profile=
workspace=
run_id=
render_only=false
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
        --run-id) run_id=${2:-}; shift 2 ;;
        --render-only) render_only=true; shift ;;
        *) usage ;;
    esac
done

case "$profile" in
    standalone)
        test -z "$workspace" && test -z "$run_id" && test "$render_only" = false || usage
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
    standalone-disposable)
        test -z "$workspace" || usage
        command -v docker >/dev/null
        command -v python3 >/dev/null
        command -v flock >/dev/null
        command -v curl >/dev/null
        docker info >/dev/null
        trusted_key=${TRUSTED_COSIGN_PUBLIC_KEY:-}
        test -n "$trusted_key" && test -f "$trusted_key" || { echo "TRUSTED_COSIGN_PUBLIC_KEY must name the reviewed public key" >&2; exit 1; }
        npmrc=${NPMRC:-$HOME/.npmrc}
        test -f "$npmrc" || { echo "NPMRC must name a readable GitHub Packages npm configuration" >&2; exit 1; }
        # A logged-in developer shell may contain real provider credentials.
        # Standalone verification owns no external authority, so clear every
        # optional provider, backup, mail, Cloudflare, and telemetry input
        # before either secret bootstrap or Compose interpolation.
        for external_name in \
            AZURE_DOCUMENT_ENDPOINT AZURE_DOCUMENT_KEY AZURE_DOCUMENT_API_VERSION \
            DOCUMENT_OPENAI_ENDPOINT DOCUMENT_OPENAI_KEY DOCUMENT_OPENAI_MODEL DOCUMENT_OPENAI_PROJECT_ID \
            INVENTORY_OPENAI_ENDPOINT INVENTORY_OPENAI_KEY INVENTORY_OPENAI_MODEL \
            INVENTORY_AZURE_MULTIMODAL_ENDPOINT INVENTORY_AZURE_MULTIMODAL_KEY INVENTORY_AZURE_MULTIMODAL_MODEL \
            INVENTORY_GEMINI_ENDPOINT INVENTORY_GEMINI_KEY INVENTORY_GEMINI_MODEL \
            INVENTORY_CLAUDE_ENDPOINT INVENTORY_CLAUDE_KEY INVENTORY_CLAUDE_MODEL \
            INVENTORY_UPCITEMDB_ENDPOINT INVENTORY_UPCITEMDB_KEY \
            INVENTORY_VISION_PRIMARY INVENTORY_VISION_SECONDARY \
            DOCUMENT_EXTRACTION_PRIMARY DOCUMENT_EXTRACTION_FALLBACKS \
            BACKUP_S3_BUCKET BACKUP_S3_ENDPOINT BACKUP_S3_REGION \
            BACKUP_S3_ACCESS_KEY_ID BACKUP_S3_SECRET_ACCESS_KEY \
            RESTORE_S3_ACCESS_KEY_ID RESTORE_S3_SECRET_ACCESS_KEY \
            BACKUP_AGE_RECIPIENT BACKUP_AGE_IDENTITY_FILE BACKUP_ENCRYPTION_KEY_ID \
            BACKUP_RETENTION_DAYS CONTROL_BACKUP_SCHEDULER_ENABLED CONTROL_BACKUP_INTERVAL_SECONDS \
            CLOUDFLARE_TUNNEL_TOKEN CONTROL_CLOUDFLARE_API_TOKEN CONTROL_CLOUDFLARE_ZONE_ID \
            CONTROL_MAIL_SCW_PROJECT_ID CONTROL_MAIL_SCW_SECRET_KEY CONTROL_MAIL_SNS_TOPIC_ARN MAIL_WEBHOOK_URL \
            DEPLOYMENT_DRIVER_URL \
            OTEL_EXPORTER_OTLP_ENDPOINT OTEL_TRACES_SAMPLER OTEL_TRACES_SAMPLER_ARG \
            DRIVER_POSTGRES_CA_SOURCE CONTROL_PAPERLESS_CAPTURED_TAG_IDS \
            CONTROL_PRIVACY_CONTROLLER_REF CONTROL_PRIVACY_PROCESSING_RECORD_REF \
            CONTROL_PRIVACY_RETENTION_APPROVAL_REF CONTROL_PRIVACY_PROCESSOR_REGISTER_REF \
            CONTROL_PRIVACY_DPIA_APPROVAL_REF CONTROL_PRIVACY_PROCESSING_REGION \
            COMPOSE_PROJECT_NAME WORKSPACE_DOCKER_NAMESPACE WORKSPACE_SECRET_ROOT \
            WORKSPACE_RECOVERY_SECRET_SOURCE WORKSPACE_INVITATION_PUBLIC_KEYS_FILE \
            WORKSPACE_INVITATION_PRIVATE_KEYS_FILE WORKSPACE_RAUTHY_CLIENTS_FILE \
            WORKSPACE_RAUTHY_API_KEYS_FILE WORKSPACE_EXPORT_ROOT PUBLIC_DOMAIN \
            CONTROL_API_PORT CONTROL_WEB_PORT RAUTHY_HTTP_PORT ODOO_HTTP_PORT \
            RAUTHY_HTTPS_PORT MINIO_API_PORT MINIO_CONSOLE_PORT WORKSPACE \
            CONTROL_DATA_MODE CONTROL_OPERATOR_EMAILS CONTROL_RELEASE_ID \
            CONTROL_PRIVACY_LOOKUP_KEY_ID CONTROL_PRIVACY_EXPORT_KEY_ID \
            INVITATION_SIGNING_KEY_ID RAUTHY_BOOTSTRAP_ADMIN_EMAIL RAUTHY_ENC_KEY_ACTIVE \
            ODOO_RUNTIME_UID ODOO_RUNTIME_GID \
            DISPOSABLE_CONTROL_IMAGE DISPOSABLE_WEB_IMAGE \
            DISPOSABLE_PAPERLESS_IMAGE DISPOSABLE_BACKUP_IMAGE
        do
            unset "$external_name"
        done
        if test -z "$run_id"; then
            run_id="$(date -u +%Y%m%d%H%M%S)-$$"
        fi
        case "$run_id" in *[!a-z0-9-]*|"") echo "RUN_ID must use lowercase letters, digits, and hyphens" >&2; exit 2 ;; esac
        test "${#run_id}" -le 32 || { echo "RUN_ID must be at most 32 characters" >&2; exit 2; }
        namespace="mb-e2-$run_id"
        namespace_lock="/tmp/mb-docker-recovery-$namespace.lock"
        exec 9>>"$namespace_lock"
        flock -n 9 || { echo "another Docker recovery run holds namespace: $namespace" >&2; exit 1; }
        disposable_root=$(mktemp -d "/tmp/mb-docker-recovery-$run_id.XXXXXX")
        environment="$disposable_root/.env"
        rendered="$disposable_root/compose.json"
        control_image="$namespace-control:local"
        web_image="$namespace-web:local"
        paperless_image="$namespace-paperless:local"
        backup_image="$namespace-backup:local"
        recovery_sentinel="/var/empty/$namespace-recovery-secrets"
        resources_started=false
        cleanup_disposable() {
            trap - EXIT HUP INT TERM
            if test "$resources_started" = true && test -f "$environment"; then
                docker compose --project-name "$namespace" --env-file "$environment" \
                    -f deploy/compose.yml -f deploy/compose.disposable.yml \
                    down --volumes --remove-orphans >/dev/null 2>&1 || :
                docker image rm "$control_image" "$web_image" "$paperless_image" "$backup_image" >/dev/null 2>&1 || :
            fi
            case "$disposable_root" in /tmp/mb-docker-recovery-*) rm -rf -- "$disposable_root" ;; esac
            rm -f -- "$namespace_lock"
            flock -u 9
        }
        trap cleanup_disposable EXIT HUP INT TERM

        test -z "$(docker ps -aq --filter "label=com.docker.compose.project=$namespace")" || {
            echo "disposable Compose project already exists: $namespace" >&2
            exit 1
        }
        for image in "$control_image" "$web_image" "$paperless_image" "$backup_image"; do
            if docker image inspect "$image" >/dev/null 2>&1; then
                echo "disposable image already exists: $image" >&2
                exit 1
            fi
        done

        ports=$(python3 -c 'import socket
sockets = [socket.socket() for _ in range(4)]
for item in sockets: item.bind(("127.0.0.1", 0))
print(" ".join(str(item.getsockname()[1]) for item in sockets))')
        set -- $ports
        control_api_port=$1
        control_web_port=$2
        rauthy_http_port=$3
        odoo_http_port=$4
        ./deploy/bootstrap-local-env.sh "$environment"
        install -d -m 0700 "$disposable_root/secrets/release"
        install -m 0444 "$trusted_key" "$disposable_root/secrets/release/cosign.pub"
        {
            printf '%s\n' \
                "COMPOSE_PROJECT_NAME=$namespace" \
                "WORKSPACE_DOCKER_NAMESPACE=$namespace" \
                "WORKSPACE_SECRET_ROOT=$disposable_root/secrets/runtime" \
                "WORKSPACE_RAUTHY_CLIENTS_FILE=$disposable_root/secrets/rauthy/clients.json" \
                "WORKSPACE_RAUTHY_API_KEYS_FILE=$disposable_root/secrets/rauthy/api_keys.json" \
                "WORKSPACE_INVITATION_PUBLIC_KEYS_FILE=$disposable_root/secrets/invitation/public-keys.json" \
                "WORKSPACE_INVITATION_PRIVATE_KEYS_FILE=$disposable_root/secrets/invitation/private-keys.json" \
                "WORKSPACE_RECOVERY_SECRET_SOURCE=$recovery_sentinel" \
                "PUBLIC_DOMAIN=" \
                "BACKUP_S3_BUCKET=" \
                "BACKUP_S3_ENDPOINT=" \
                "BACKUP_S3_REGION=" \
                "BACKUP_AGE_IDENTITY_FILE=" \
                "BACKUP_ENCRYPTION_KEY_ID=" \
                "BACKUP_RETENTION_DAYS=" \
                "CONTROL_BACKUP_SCHEDULER_ENABLED=false" \
                "CONTROL_CLOUDFLARE_ZONE_ID=" \
                "CONTROL_MAIL_SCW_PROJECT_ID=" \
                "CONTROL_MAIL_SNS_TOPIC_ARN=" \
                "OTEL_EXPORTER_OTLP_ENDPOINT=" \
                "CONTROL_API_PORT=$control_api_port" \
                "CONTROL_WEB_PORT=$control_web_port" \
                "RAUTHY_HTTP_PORT=$rauthy_http_port" \
                "ODOO_HTTP_PORT=$odoo_http_port" \
                "DISPOSABLE_CONTROL_IMAGE=$control_image" \
                "DISPOSABLE_WEB_IMAGE=$web_image" \
                "DISPOSABLE_PAPERLESS_IMAGE=$paperless_image" \
                "DISPOSABLE_BACKUP_IMAGE=$backup_image"
        } >> "$environment"
        for external_secret in \
            azure_document_key document_openai_key inventory_openai_key \
            inventory_azure_multimodal_key inventory_gemini_key inventory_claude_key \
            inventory_upcitemdb_key backup_s3_access_key_id backup_s3_secret_access_key \
            restore_s3_access_key_id restore_s3_secret_access_key backup_age_recipient \
            cloudflare_tunnel_token control_cloudflare_api_token control_mail_scw_secret_key
        do
            test ! -s "$disposable_root/secrets/runtime/$external_secret" || {
                echo "standalone-disposable external secret is unexpectedly populated: $external_secret" >&2
                exit 1
            }
        done
        export NPMRC="$npmrc" \
            COMPOSE_PROJECT_NAME="$namespace" \
            WORKSPACE_DOCKER_NAMESPACE="$namespace" \
            WORKSPACE_SECRET_ROOT="$disposable_root/secrets/runtime" \
            WORKSPACE_RECOVERY_SECRET_SOURCE="$recovery_sentinel" \
            WORKSPACE_INVITATION_PUBLIC_KEYS_FILE="$disposable_root/secrets/invitation/public-keys.json" \
            WORKSPACE_INVITATION_PRIVATE_KEYS_FILE="$disposable_root/secrets/invitation/private-keys.json" \
            WORKSPACE_RAUTHY_CLIENTS_FILE="$disposable_root/secrets/rauthy/clients.json" \
            WORKSPACE_RAUTHY_API_KEYS_FILE="$disposable_root/secrets/rauthy/api_keys.json" \
            PUBLIC_DOMAIN= CONTROL_DATA_MODE=synthetic \
            CONTROL_API_PORT="$control_api_port" CONTROL_WEB_PORT="$control_web_port" \
            RAUTHY_HTTP_PORT="$rauthy_http_port" ODOO_HTTP_PORT="$odoo_http_port" \
            DISPOSABLE_CONTROL_IMAGE="$control_image" DISPOSABLE_WEB_IMAGE="$web_image" \
            DISPOSABLE_PAPERLESS_IMAGE="$paperless_image" DISPOSABLE_BACKUP_IMAGE="$backup_image" \
            BACKUP_S3_BUCKET= BACKUP_S3_ENDPOINT= BACKUP_S3_REGION= \
            BACKUP_AGE_IDENTITY_FILE= BACKUP_ENCRYPTION_KEY_ID= BACKUP_RETENTION_DAYS= \
            CONTROL_BACKUP_SCHEDULER_ENABLED=false CONTROL_CLOUDFLARE_ZONE_ID= \
            CONTROL_MAIL_SCW_PROJECT_ID= CONTROL_MAIL_SNS_TOPIC_ARN= \
            OTEL_EXPORTER_OTLP_ENDPOINT=
        ./deploy/generate-local-config.sh "$environment"
        docker compose --project-name "$namespace" --env-file "$environment" \
            -f deploy/compose.yml -f deploy/compose.disposable.yml config --format json > "$rendered"
        python3 tools/validate_disposable_compose.py "$rendered" "$namespace" \
            "$control_api_port" "$control_web_port" "$rauthy_http_port" "$odoo_http_port" \
            "$disposable_root" "$npmrc"
        volumes=$(python3 -c 'import json, sys
model = json.load(open(sys.argv[1], encoding="utf-8"))
print(" ".join(item["name"] for item in model.get("volumes", {}).values()))' "$rendered")
        for volume in $volumes; do
            if docker volume inspect "$volume" >/dev/null 2>&1; then
                echo "disposable volume already exists: $volume" >&2
                exit 1
            fi
        done
        if docker network inspect "$namespace-runtime" >/dev/null 2>&1; then
            echo "disposable network already exists: $namespace-runtime" >&2
            exit 1
        fi
        container_names=$(python3 -c 'import json, sys
model = json.load(open(sys.argv[1], encoding="utf-8"))
print(" ".join(item["container_name"] for item in model.get("services", {}).values() if "container_name" in item))' "$rendered")
        for container_name in $container_names; do
            if docker container inspect "$container_name" >/dev/null 2>&1; then
                echo "disposable container already exists: $container_name" >&2
                exit 1
            fi
        done
        services=$(docker compose --project-name "$namespace" --env-file "$environment" \
            -f deploy/compose.yml -f deploy/compose.disposable.yml config --services | paste -sd, -)
        echo "profile=standalone-disposable compose_project=$namespace temporary_root=$disposable_root services=$services volumes=$(printf '%s' "$volumes" | paste -sd, -)"
        if test "$render_only" = true; then
            echo "standalone-disposable Compose rendering passed"
            exit 0
        fi
        echo "standalone-disposable cannot exercise durable recovery: standalone configuration intentionally has no S3 bucket/writer/reader authority or age identity; provision a registered disposable managed workspace with an exporter-owned recovery secret generation" >&2
        exit 1
        ;;
    workspace)
        test -n "$workspace" && test -z "$run_id" && test "$render_only" = false || usage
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
