#!/bin/sh
# Backs up the two databases no workshop backup contains: mb_control (accounts,
# workshops, memberships) and rauthy (sign-in). Each is dumped by its owner,
# encrypted before it touches the disk, uploaded to platform/<time>/ in the
# backup bucket and read back. complete.json goes last: without it a backup
# does not count.
#
#   platform-backup.sh       one backup now, then one a day (the container)
#   platform-backup.sh once  one backup now
#
# Restore: docs/runbooks/restore-platform-databases.md
set -eu
# shellcheck disable=SC3040 # busybox sh has it
set -o pipefail
umask 077

if [ "${1:-}" != once ]; then
  while :; do
    # A separate process, because "set -e" is off inside a condition.
    if "$0" once; then
      touch /tmp/platform-backup-ok
      sleep 86400
    else
      echo "platform backup failed; trying again in 15 minutes" >&2
      sleep 900
    fi
  done
fi

: "${S3_ENDPOINT:?}" "${S3_BUCKET:?}" "${AWS_DEFAULT_REGION:?}" "${BACKUP_ENCRYPTION_KEY_ID:?}"
secrets=${SECRET_ROOT:-/run/secrets}
recipient=$(cat "$secrets/backup_age_recipient")
AWS_ACCESS_KEY_ID=$(cat "$secrets/backup_s3_access_key_id")
AWS_SECRET_ACCESS_KEY=$(cat "$secrets/backup_s3_secret_access_key")
export AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY

started=$(date -u +%Y%m%dT%H%M%SZ)
target="s3://$S3_BUCKET/platform/$started"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

digest() { sha256sum | cut -d' ' -f1; }

upload() {
  aws --endpoint-url "$S3_ENDPOINT" s3 cp --only-show-errors "$work/$1" "$target/$1"
  stored=$(aws --endpoint-url "$S3_ENDPOINT" s3 cp --only-show-errors "$target/$1" - | digest)
  [ "$stored" = "$(digest <"$work/$1")" ] || { echo "$target/$1 differs from what was sent" >&2; exit 1; }
}

# Owners and grants stay in the dumps; the restore needs them.
dump() {
  PGPASSWORD=$(cat "$secrets/$3") pg_dump --format=custom --host="${PGHOST:-postgres}" \
    --username="$2" "$1" | age -r "$recipient" -o "$work/$1.dump.age"
  upload "$1.dump.age"
}

dump mb_control control control_postgres_password
dump rauthy rauthy rauthy_postgres_password
printf '{"created_at":"%s","release":"%s","encryption_key_id":"%s","files":["mb_control.dump.age","rauthy.dump.age"]}\n' \
  "$started" "${CONTROL_RELEASE_ID:-unknown}" "$BACKUP_ENCRYPTION_KEY_ID" >"$work/complete.json"
upload complete.json
echo "platform backup $target is complete"
