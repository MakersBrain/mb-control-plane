# Restore test

Proves on staging that an owner can put a workshop back from a backup, through
the same pages an owner uses. Run it after every change to backups, restores,
the backup bucket's access or the Odoo image, and before a release goes to
production.

## Run

From an `mb-infra` checkout beside this repository, in a shell with node and
Chromium:

```sh
nix develop --no-write-lock-file "path:$HOME/projects-caddy/nix-dev-shells/web" \
  -c scripts/restore-test.sh
```

It needs SSH access to Toxora and nothing else: no Infisical login, no stored
password, no browser window. The last line says `PASSED` or `FAILED`, and the
exit status follows it.

## What it does

1. Gives the account `restore-test@staging.makersbrain.net` a new random
   password on the server. The first run creates the account.
2. Signs in to the control panel in a headless Chromium and creates the
   workshop `restore-test` if it does not exist.
3. Adds a product with a random photo in Odoo, and makes a backup.
4. Deletes that product and adds another one.
5. Restores the backup.
6. Signs in to Odoo again and compares: the first product is back with exactly
   the same photo, and the second one is gone.

Step 6 is the proof. The panel's own "Succeeded" is not: it once appeared over
a workshop that had not been restored.

The test only runs against a `staging.` domain, and only types the password on
the staging sign-in page. It adds and deletes products, so never give it a
workshop someone uses.

## Requirements on staging

- `CONTROL_REQUIRE_MFA=false`: restoring then needs a password sign-in of the
  last ten minutes instead of a passkey, which a script does not have.
  Production always asks for the second factor.
- The restore key may read the backups: `reader_application_id` in
  `mb-infra/environments/shared/backup-buckets`.

## When it fails

- `operation ... failed` during the restore: the workshop is as it was. Read
  the driver's log, and see [failed-restore.md](failed-restore.md).
- `403 ... Forbidden` in the exited `mb-control-download-*` container: the
  restore key may not read the bucket.
- `the workshop differs from the backup`: the restore ran but brought back the
  wrong data. The line shows both sides. Treat it as a release blocker.
- `sign-in did not finish`: `SCREENSHOT=/path/page.png` saves the last page.

To watch it, start Chrome with `--remote-debugging-port=9333` and set
`CDP_URL=http://127.0.0.1:9333`.

This test uses the control panel. The quarterly
[backup drill](backup-drill.md) is the other half: it restores by hand, without
the control plane.
