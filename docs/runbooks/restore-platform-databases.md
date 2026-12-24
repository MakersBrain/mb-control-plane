# Restore the control and Rauthy databases

Use this when `mb_control` (accounts, workshops, memberships) or `rauthy`
(sign-in) is lost or damaged, or when a release ran a migration the previous
release cannot read. `platform-backup` (`deploy/compose.backup.yml`) stores both
once a day, and whenever a deploy recreates it, under `platform/<time>/` in the
backup bucket. A backup without `complete.json` is unfinished: do not use it.

Restore both databases from the same backup. Everything written after it is
lost, including erasures and workshop deletions: redo those before letting users
back in.

This does not bring back workshop data. On a host that lost its disk, each
workshop's Odoo and Paperless data must then be restored from its own backup, by
hand as in [backup-drill.md](backup-drill.md); that has not been rehearsed on an
empty host.

## 1. Stop everything that uses the databases

On the host, as root. A new host needs one deploy first, which creates the
database logins and writes the secrets.

```sh
cd /srv/makersbrain
docker stop mb-control-control-api-1 mb-control-worker-1 mb-control-docker-driver-1 \
  mb-control-rauthy-1 mb-control-platform-backup-1
```

## 2. Open a shell with the backup tools

```sh
docker run --rm -it --user 0:0 --network mb-control-runtime \
  --env-file deploy/.env -e PGHOST=postgres -e PGUSER=postgres \
  -v "$PWD/deploy/secrets/runtime:/run/secrets:ro" \
  -v "$PWD/recovery:/run/identity:ro" \
  "$(sed -n 's/^BACKUP_IMAGE=//p' deploy/images.env)" sh
```

In it:

```sh
set -o pipefail
export AWS_ACCESS_KEY_ID=$(cat /run/secrets/backup_s3_access_key_id)
export AWS_SECRET_ACCESS_KEY=$(cat /run/secrets/backup_s3_secret_access_key)
export AWS_DEFAULT_REGION=$BACKUP_S3_REGION
export PGPASSWORD=$(cat /run/secrets/postgres_superuser_password)
s3() { aws --endpoint-url "$BACKUP_S3_ENDPOINT" s3 "$@"; }
s3 ls "s3://$BACKUP_S3_BUCKET/platform/"
```

## 3. Fetch and decrypt

```sh
from=s3://$BACKUP_S3_BUCKET/platform/<time>
s3 cp "$from/complete.json" -          # note "release"
for database in mb_control rauthy; do
  s3 cp "$from/$database.dump.age" - |
    age -d -i /run/identity/BACKUP_AGE_IDENTITY >"/tmp/$database.dump" &&
    pg_restore --list "/tmp/$database.dump" >/dev/null && echo "$database is readable"
done
```

Continue only if both are readable. For a drill, skip step 1 and stop here after
restoring into a scratch database (`createdb drill; pg_restore --exit-on-error
-d drill /tmp/mb_control.dump; dropdb drill`).

## 4. Replace the databases

This drops both databases.

```sh
for database in mb_control rauthy; do
  pg_restore --clean --if-exists --create --exit-on-error -d postgres "/tmp/$database.dump" || break
done
```

Leave the shell; the decrypted dumps go with it.

## 5. Start again

Deploy the release named in `complete.json`, or a later one that includes its
migrations, with mb-infra's `scripts/deploy.sh ENV SHA`. Then sign in, open a
workshop, and record the backup used and what had to be redone.
