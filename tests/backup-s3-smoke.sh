#!/bin/sh
# Exercises the backup image against a throwaway S3 server: the encrypted transfer
# workshop backups use, then deploy/platform-backup.sh and its restore.
set -eu
cd "$(dirname "$0")/.."

image=${BACKUP_IMAGE:-mb-control-backup:local}
network="mb-backup-smoke-$$"
server="mb-backup-smoke-server-$$"
postgres="mb-backup-smoke-postgres-$$"
workdir=$(mktemp -d)
cleanup() {
  docker rm -f "$server" "$postgres" "$postgres-new" >/dev/null 2>&1 || true
  docker network rm "$network" >/dev/null 2>&1 || true
  rm -rf -- "$workdir"
}
trap cleanup EXIT INT TERM

docker network create "$network" >/dev/null
docker run -d --rm --name "$server" --network "$network" \
  -e ROOT_ACCESS_KEY=smoke-access -e ROOT_SECRET_KEY=smoke-secret-password --tmpfs /data \
  ghcr.io/versity/versitygw:v1.12.0@sha256:6c597c8e9f7aa4ea25ebc1c414349949d1b385a08eac84705e1ec2a876bb8158 \
  --port :9000 posix /data >/dev/null

s3() {
  docker run --rm --network "$network" -e AWS_ACCESS_KEY_ID=smoke-access \
    -e AWS_SECRET_ACCESS_KEY=smoke-secret-password -e AWS_DEFAULT_REGION=us-east-1 \
    "$image" aws --endpoint-url "http://$server:9000" s3 "$@"
}
ready=false
for _ in $(seq 1 20); do
  if s3 mb s3://recovery >/dev/null 2>&1; then
    ready=true
    break
  fi
  sleep 1
done
test "$ready" = true

docker run --rm --user 0:0 -v "$workdir:/work" "$image" sh -ec '
  umask 077
  age-keygen -o /work/identity >/dev/null 2>&1
  age-keygen -o /work/wrong-identity >/dev/null 2>&1
  recipient=$(age-keygen -y /work/identity)
  printf recovery-s3-smoke | zstd -q | age -r "$recipient" -o /work/object.enc
  sha256sum /work/object.enc | cut -d" " -f1 >/work/object.sha256
'
docker run --rm --user 0:0 --network "$network" -v "$workdir:/work" \
  -e AWS_ACCESS_KEY_ID=smoke-access -e AWS_SECRET_ACCESS_KEY=smoke-secret-password \
  -e AWS_DEFAULT_REGION=us-east-1 "$image" sh -ec \
  "aws --endpoint-url http://$server:9000 s3 cp --only-show-errors /work/object.enc s3://recovery/workshops/fixture/recovery/fixture/object.enc && aws --endpoint-url http://$server:9000 s3 cp --only-show-errors s3://recovery/workshops/fixture/recovery/fixture/object.enc /work/download.enc"
docker run --rm --user 0:0 -v "$workdir:/work" "$image" sh -ec '
  set -o pipefail
  test "$(sha256sum /work/download.enc | cut -d" " -f1)" = "$(cat /work/object.sha256)"
  test "$(age -d -i /work/identity /work/download.enc | zstd -q -d)" = recovery-s3-smoke
  if age -d -i /work/wrong-identity /work/download.enc >/dev/null 2>&1; then exit 1; fi
  printf tampered >>/work/download.enc
  test "$(sha256sum /work/download.enc | cut -d" " -f1)" != "$(cat /work/object.sha256)"
'

echo "encrypted S3 upload, download, wrong-key, and tamper checks passed"

# deploy/platform-backup.sh and the restore in
# docs/runbooks/restore-platform-databases.md, onto a second, fresh PostgreSQL.
mkdir "$workdir/secrets"
for name in postgres_superuser control_postgres control_app_postgres \
  control_tenant_api_postgres control_driver_postgres rauthy_postgres odoo_postgres; do
  printf 'smoke-%s' "$name" >"$workdir/secrets/${name}_password"
done
printf smoke-access >"$workdir/secrets/backup_s3_access_key_id"
printf smoke-secret-password >"$workdir/secrets/backup_s3_secret_access_key"
docker run --rm --user 0:0 -v "$workdir:/work" "$image" sh -ec '
  age-keygen -y /work/identity >/work/secrets/backup_age_recipient
  chmod 0755 /work /work/secrets; chmod 0444 /work/secrets/*'

start_postgres() {
  set -- "$1" -e POSTGRES_PASSWORD_FILE=/run/secrets/postgres_superuser_password
  for name in control control_app control_tenant_api control_driver rauthy odoo; do
    upper=$(printf %s "$name" | tr '[:lower:]' '[:upper:]')
    set -- "$@" -e "${upper}_POSTGRES_PASSWORD=@/run/secrets/${name}_postgres_password"
  done
  name=$1; shift
  docker run -d --rm --name "$name" --network "$network" "$@" \
    -v "$workdir/secrets:/run/secrets:ro" \
    -v "$PWD/deploy/init-databases.sh:/docker-entrypoint-initdb.d/01-databases.sh:ro" \
    "$(sed -n 's/^ *DRIVER_POSTGRES_IMAGE: //p' deploy/compose.yml)" >/dev/null
}
wait_postgres() {
  # Over TCP: the first-boot server that runs the init scripts has only a socket.
  for _ in $(seq 1 60); do
    docker exec "$1" pg_isready -q -h 127.0.0.1 -U postgres && return 0
    sleep 1
  done
  docker logs "$1" >&2
  return 1
}
query() { docker exec "$1" psql -X -At -v ON_ERROR_STOP=1 -U "$2" -d "$3" -c "$4"; }
# What a restore has to bring back: rows, owners, grants and policies.
fingerprint() {
  query "$1" postgres mb_control "select 'tables', count(*) from pg_tables where schemaname='control' and tableowner='control'
    union all select 'grants', count(*) from information_schema.role_table_grants where grantee in ('control_app','control_tenant_api','control_driver')
    union all select 'policies', count(*) from pg_policies
    union all select 'database ' || datname || ' ' || pg_get_userbyid(datdba), coalesce(array_length(datacl, 1), 0) from pg_database where datname in ('mb_control','rauthy') order by 1"
  query "$1" control_app mb_control 'select count(*) from control.smoke_marker'
  query "$1" rauthy rauthy 'select value from smoke_marker'
}

start_postgres "$postgres"
start_postgres "$postgres-new"
wait_postgres "$postgres"
for migration in migrations/[0-9]*.sql; do
  docker exec -i "$postgres" psql -X -q -v ON_ERROR_STOP=1 -U control -d mb_control <"$migration" >/dev/null
done
query "$postgres" control mb_control 'create table control.smoke_marker(value text); alter table control.smoke_marker enable row level security; create policy smoke on control.smoke_marker to control_app using (true); grant select on control.smoke_marker to control_app; insert into control.smoke_marker values ($$control$$)' >/dev/null
query "$postgres" rauthy rauthy 'create table smoke_marker(value text); insert into smoke_marker values ($$rauthy$$)' >/dev/null

docker run --rm --network "$network" -v "$workdir/secrets:/run/secrets:ro" \
  -e PGHOST="$postgres" -e S3_ENDPOINT="http://$server:9000" -e S3_BUCKET=recovery \
  -e AWS_DEFAULT_REGION=us-east-1 -e BACKUP_ENCRYPTION_KEY_ID=smoke -e CONTROL_RELEASE_ID=smoke \
  "$image" platform-backup.sh once

wait_postgres "$postgres-new"
docker run --rm -i --user 0:0 --network "$network" -v "$workdir/secrets:/run/secrets:ro" \
  -v "$workdir/identity:/run/identity/BACKUP_AGE_IDENTITY:ro" -e PGHOST="$postgres-new" -e PGUSER=postgres \
  -e S3_ENDPOINT="http://$server:9000" -e AWS_DEFAULT_REGION=us-east-1 "$image" sh -eu <<'RESTORE'
set -o pipefail
export AWS_ACCESS_KEY_ID=$(cat /run/secrets/backup_s3_access_key_id) AWS_SECRET_ACCESS_KEY=$(cat /run/secrets/backup_s3_secret_access_key)
export PGPASSWORD=$(cat /run/secrets/postgres_superuser_password)
s3() { aws --endpoint-url "$S3_ENDPOINT" s3 "$@"; }
from=s3://recovery/platform/$(s3 ls s3://recovery/platform/ | awk '{print $2}')
s3 cp "${from}complete.json" - | grep -q '"release":"smoke"'
for database in mb_control rauthy; do
  s3 cp "$from$database.dump.age" - | age -d -i /run/identity/BACKUP_AGE_IDENTITY >"/tmp/$database.dump"
  pg_restore --clean --if-exists --create --exit-on-error -d postgres "/tmp/$database.dump"
done
RESTORE
fingerprint "$postgres" >"$workdir/before"
fingerprint "$postgres-new" >"$workdir/after"
cat "$workdir/after"
diff "$workdir/before" "$workdir/after"

# A database it cannot reach means a failure and no complete.json.
s3 rm --recursive --only-show-errors s3://recovery/platform/
if docker run --rm --network "$network" -v "$workdir/secrets:/run/secrets:ro" \
  -e PGHOST="$network-missing" -e S3_ENDPOINT="http://$server:9000" -e S3_BUCKET=recovery \
  -e AWS_DEFAULT_REGION=us-east-1 -e BACKUP_ENCRYPTION_KEY_ID=smoke "$image" platform-backup.sh once 2>/dev/null; then
  echo "platform-backup.sh succeeded without a database" >&2
  exit 1
fi
test -z "$(s3 ls --recursive s3://recovery/ | grep complete.json)"

echo "platform backup, restore onto a fresh server, and failure checks passed"
