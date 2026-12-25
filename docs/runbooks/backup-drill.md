# Quarterly backup drill

Once a quarter, prove that one real portable backup can be restored by hand,
from S3, with the escrowed age identity, and without the control plane. Nothing
in this procedure touches a live workshop.

## Prepare

1. Pick a workshop whose newest backup is verified: the operator console's
   status page shows the newest verified backup, and the workshop's database
   page lists its recovery points. Note the workshop ID and recovery point ID.
2. Fetch the age identity from escrow onto the host, readable only by you. In
   production, also add a temporary `reader_grants` entry for the recovery
   prefix `workshops/<workshop>/recovery/<recovery>/` (see
   [BACKUP-RESTORE.md](../BACKUP-RESTORE.md)) and use that reader credential.

## Restore

Run the backup helper image on the runtime network, so it reaches PostgreSQL,
with the identity mounted read-only. Pass the S3 reader credential through an
env file, never on the command line.

```sh
docker run --rm -it --network <namespace>-runtime --env-file drill.env \
  -v /path/to/age-identity:/run/age-identity:ro mb-control-backup:<tag> sh
```

`drill.env` holds `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `S3_ENDPOINT`,
`S3_BUCKET`, `PGHOST`, `PGUSER` and `PGPASSWORD` (an admin role). Inside the
container:

```sh
set -eu
prefix=workshops/<workshop>/recovery/<recovery>
aws --endpoint-url "$S3_ENDPOINT" s3 cp --recursive "s3://$S3_BUCKET/$prefix/" /tmp/r/
cat /tmp/r/complete.json      # the commit marker must exist
age -d -i /run/age-identity /tmp/r/manifest.json.enc | head -c 2000
age -d -i /run/age-identity /tmp/r/odoo/database.dump.enc | zstd -d > /tmp/r/database.dump
sha256sum /tmp/r/database.dump; cat /tmp/r/odoo/database.dump.plain.sha256
drill=drill_$(date +%Y%m%d)
createdb "$drill"
pg_restore --no-owner --no-acl --exit-on-error -d "$drill" /tmp/r/database.dump
psql -d "$drill" -c "select count(*) as partners from res_partner" \
  -c "select count(*) as moves from account_move" \
  -c "select count(*) as attachments from ir_attachment"
age -d -i /run/age-identity /tmp/r/odoo/filestore.tar.zst.enc | zstd -d | tar -t | wc -l
dropdb "$drill"
```

The archive must list about as many files as there are attachments. Odoo stores
identical files once, so it can be somewhat lower, but never close to zero.

For a workshop with Documents, repeat the dump and archive checks for the
`paperless/` components.

Then read back the newest platform backup: steps 2 and 3 of
[restore-platform-databases.md](restore-platform-databases.md).

## Pass and record

The drill passes when the commit marker exists, the manifest decrypts, the
decrypted dump matches its recorded SHA-256, `pg_restore` finishes without
error, the counts are plausible next to the live workshop, and the filestore
archive lists without error.

Afterwards drop the scratch database, delete `/tmp/r`, remove the identity from
the host and revoke the temporary reader grant. Record the date, workshop,
recovery point, result and anything that went wrong in the operations log.
