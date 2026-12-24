#!/bin/sh
# Runs deploy/server.sh up on a small Compose project and checks that it
# restarts the services whose secrets changed, and no others. Only the image
# registry, the readiness request and the waiting are faked.
set -eu
cd "$(dirname "$0")/.."

root=$(mktemp -d)
project="mb-secret-restart-$$"
cleanup() {
  docker compose --project-name "$project" down --timeout 1 >/dev/null 2>&1 || true
  rm -rf -- "$root"
}
trap cleanup EXIT INT TERM

mkdir -p "$root/bin" "$root/deploy/secrets/runtime" "$root/recovery"
cp deploy/server.sh "$root/deploy/"
printf '#!/bin/sh\n' >"$root/deploy/generate-local-config.sh"
real_docker=$(command -v docker)
cat >"$root/bin/docker" <<EOF
#!/bin/sh
case "\$1 \$2" in
  "pull "*) exit 0 ;;
  "image inspect") for last; do :; done; echo "\${last%:*}@sha256:0" ;;
  "compose "*) shift; exec "$real_docker" compose --project-name "$project" "\$@" ;;
  *) exec "$real_docker" "\$@" ;;
esac
EOF
printf '#!/bin/sh\n' | tee "$root/bin/curl" >"$root/bin/sleep"
chmod +x "$root"/bin/* "$root"/deploy/*.sh

cat >"$root/deploy/.env" <<EOF
IMAGE_PREFIX=registry.example/mb
WORKSPACE_RECOVERY_SECRET_SOURCE=$root/recovery
EOF
cat >"$root/deploy/compose.yml" <<'EOF'
x-service: &service
  image: alpine:3.22@sha256:14358309a308569c32bdc37e2e0e9694be33a9d99e68afb0f5ff33cc1f695dce
  command: ["sleep", "infinity"]
  init: true
services:
  changed: {<<: *service, secrets: [first]}
  unchanged: {<<: *service, secrets: [second]}
  postgres: {<<: *service, secrets: [first]}
  recovery: {<<: *service, volumes: ["${WORKSPACE_RECOVERY_SECRET_SOURCE}:/recovery:ro"]}
secrets:
  first: {file: ./secrets/runtime/first}
  second: {file: ./secrets/runtime/second}
EOF
for overlay in cloudflare backup server; do
  echo 'services: {}' >"$root/deploy/compose.$overlay.yml"
done
printf 'smtp_password = "x"\n' >"$root/deploy/secrets/runtime/rauthy_config.toml"

# As mb-infra writes a file: by replacing it, and only when it differs.
write() {
  printf '%s' "$2" >"$1.new"
  mv "$1.new" "$1"
}
up() {
  PATH="$root/bin:$PATH" "$root/deploy/server.sh" up 0123456789012345678901234567890123456789 \
    >"$root/log" 2>&1 || { cat "$root/log" >&2; exit 1; }
}
started() {
  for service in changed unchanged postgres recovery; do
    docker inspect --format "$service {{.State.StartedAt}}" "$project-$service-1"
  done
}
# Fails unless exactly the services in $2 restarted during the last up.
expect() {
  started >"$root/after"
  actual=$(diff "$root/before" "$root/after" | sed -n 's/^> \([a-z]*\) .*/\1/p' | tr '\n' ' ')
  mv "$root/after" "$root/before"
  [ "$actual" = "$2" ] || {
    echo "$1: restarted '$actual', expected '$2'" >&2
    cat "$root/log" >&2
    exit 1
  }
}

write "$root/deploy/secrets/runtime/first" old
write "$root/deploy/secrets/runtime/second" old
write "$root/recovery/key" old
up
started >"$root/before"
up
expect "nothing changed" ""
write "$root/deploy/secrets/runtime/first" new
up
expect "a runtime secret changed" "changed "
[ "$(docker exec "$project-changed-1" cat /run/secrets/first)" = new ]
write "$root/recovery/key" new
up
expect "the recovery key changed" "recovery "
echo "server.sh restarts exactly the services whose secrets changed"
