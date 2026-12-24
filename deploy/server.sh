#!/bin/sh
# Runs the control plane on a staging or production host.
#
# The host keeps one directory (for example /srv/makersbrain) holding deploy/
# from the commit being run, plus its own deploy/.env and deploy/secrets/,
# which mb-infra writes from Infisical. Run this from that directory:
#
#   deploy/server.sh up SHA            pull SHA's images by digest, then (re)start
#   deploy/server.sh publish-odoo SHA  publish mb-odoo:SHA as an application release
#   deploy/server.sh status
#
# IMAGE_PREFIX in deploy/.env names the registry path, e.g. ghcr.io/makersbrain.
# A published Odoo release reaches workshops once an operator adopts it in the
# platform console, which snapshots every workshop and rolls back on failure.
set -eu
cd "$(dirname "$0")/.."
umask 077

setting() {
  sed -n "s/^$1=//p" deploy/.env | tail -n 1
}

compose() {
  docker compose --env-file deploy/.env --env-file deploy/images.env \
    -f deploy/compose.yml -f deploy/compose.cloudflare.yml -f deploy/compose.backup.yml \
    -f deploy/compose.server.yml "$@"
}

commit() {
  case "${1:-}" in
    *[!0-9a-f]*|'') echo "a full 40-character commit SHA is required" >&2; exit 2 ;;
  esac
  [ "${#1}" -eq 40 ] || { echo "a full 40-character commit SHA is required" >&2; exit 2; }
}

# Pulls one image by tag and prints its digest-pinned reference.
pinned() {
  repository="$(setting IMAGE_PREFIX)/$1"
  docker pull --quiet "$repository:$2" >/dev/null
  reference=$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$repository:$2" |
    grep -m 1 "^$repository@sha256:")
  [ -n "$reference" ] || { echo "no registry digest for $repository:$2" >&2; exit 1; }
  printf '%s\n' "$reference"
}

# Compose recreates a container when its configuration changes, but not when a
# mounted secret does: the service would keep using the old one. Restart the
# services that started before one of their secrets was written. PostgreSQL is
# left alone, because it reads its files only on first boot.
restart_on_new_secrets() {
  recovery=$(setting WORKSPACE_RECOVERY_SECRET_SOURCE)
  services=
  for container in $(compose ps --quiet); do
    service=$(docker inspect --format '{{index .Config.Labels "com.docker.compose.service"}}' "$container")
    [ "$service" != postgres ] || continue
    started=$(docker inspect --format '{{.State.StartedAt}}' "$container")
    for source in $(docker inspect --format '{{range .Mounts}}{{println .Source}}{{end}}' "$container"); do
      case "$source" in
        "$PWD"/deploy/secrets/runtime/*|"$PWD"/deploy/secrets/invitation/*|"$recovery") ;;
        *) continue ;;
      esac
      newer=$(find "$source" -type f -newermt "$started")
      if [ -n "$newer" ]; then
        services="$services $service"
        break
      fi
    done
  done
  [ -n "$services" ] || return 0
  echo "restarting services whose secrets changed:$services"
  # shellcheck disable=SC2086 # one word per service
  compose restart --no-deps $services
}

wait_ready() {
  port=$(setting CONTROL_API_PORT)
  attempt=0
  until curl --fail --silent --output /dev/null "http://127.0.0.1:${port:-8080}/health/ready"; do
    attempt=$((attempt + 1))
    if [ "$attempt" -ge 120 ]; then
      compose ps >&2
      echo "control-api did not become ready" >&2
      exit 1
    fi
    sleep 5
  done
}

up() {
  commit "${1:-}"
  [ -n "$(setting IMAGE_PREFIX)" ] || { echo "IMAGE_PREFIX is missing from deploy/.env" >&2; exit 1; }
  # compose.server.yml turns on Rauthy's SMTP, and Rauthy aborts at startup
  # without a password for it, which takes sign-in down.
  grep -Eq '^smtp_password = ".+"$' deploy/secrets/runtime/rauthy_config.toml || {
    echo "rauthy_config.toml has no [email] smtp_password; deploy with an mb-infra that writes it" >&2
    exit 1
  }
  {
    echo "CONTROL_RELEASE_ID=$1"
    echo "CONTROL_IMAGE=$(pinned mb-control "$1")"
    echo "CONTROL_WEB_IMAGE=$(pinned mb-web "$1")"
    echo "PAPERLESS_IMAGE=$(pinned mb-paperless "$1")"
    echo "BACKUP_IMAGE=$(pinned mb-backup "$1")"
  } > deploy/images.env.tmp
  mv deploy/images.env.tmp deploy/images.env
  ./deploy/generate-local-config.sh deploy/.env
  compose pull --quiet --ignore-buildable
  compose up --detach --no-build --remove-orphans
  restart_on_new_secrets
  wait_ready
  # A service that crashes on startup shows up as restarting shortly after.
  sleep 30
  restarting=$(compose ps --status restarting --services)
  if [ -n "$restarting" ]; then
    compose ps >&2
    echo "these services keep restarting: $(printf "%s" "$restarting" | tr "\n" " ")" >&2
    echo "read their logs with: docker compose ... logs <service>" >&2
    exit 1
  fi
  compose ps
  echo "control plane $1 is ready"
}

publish_odoo() {
  commit "${1:-}"
  image=$(pinned mb-odoo "$1")
  id="odoo-$(date -u +%Y.%m.%d)-$(printf '%.7s' "$1")"
  version=$(jq -er '.version' deploy/capability-registry.json)
  body=$(jq -cn --arg id "$id" --arg image "$image" --arg commit "$1" --argjson version "$version" \
    '{id: $id, odoo_image: $image, source_commit: $commit, capability_registry_version: $version}')
  headers=$(mktemp)
  trap 'rm -f "$headers"' EXIT
  printf 'Authorization: Bearer %s\n' "$(cat deploy/secrets/runtime/control_release_publish_token)" > "$headers"
  port=$(setting CONTROL_API_PORT)
  curl --fail-with-body --silent --show-error \
    --header @"$headers" --header "Idempotency-Key: $id" --header 'Content-Type: application/json' \
    --data "$body" "http://127.0.0.1:${port:-8080}/internal/v1/application-releases"
  echo
  echo "published $id ($image); adopt it in the platform console to upgrade the workshops"
}

case "${1:-}" in
  up) shift; up "$@" ;;
  publish-odoo) shift; publish_odoo "$@" ;;
  status) compose ps ;;
  *) sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2 ;;
esac
