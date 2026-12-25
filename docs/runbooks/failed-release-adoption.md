# Failed release adoption

An Odoo release is one image with the MakersBrain addons baked in. mb-infra
publishes it (`deploy/server.sh publish-odoo SHA` on the host), and a release
operator adopts it on **Platform -> Releases**. Adoption runs as one durable
release operation. The driver:

1. puts every workshop in maintenance and writes the `fleet-maintenance` marker
   in the routes volume, so a driver restart keeps maintenance on;
2. stops the shared Odoo runtime;
3. snapshots each workshop: the filestore is copied to
   `filestore/<database>_pre_<hash>`, then the database is copied with
   `CREATE DATABASE <database>_pre_<hash> TEMPLATE <database>`. The hash is the
   first eight hex digits of the SHA-256 of the release id. The database copy
   is taken last, so its existence marks a complete snapshot;
4. runs `odoo --update=all` for each database with the new image;
5. starts the runtime on the new image and checks every workshop's bridge
   health;
6. drops the snapshots and lifts maintenance.

Paperless databases and media are not part of the snapshot; a release does not
touch them.

## The release was rolled back

If any step from 3 to 5 fails, the driver restores every snapshot taken so far,
restarts the previous image, checks health again, lifts maintenance, and the
release operation ends as failed with the reason. Workshops are back on the
previous release with their data from just before the upgrade. Read the
reason on the operation, fix the release (usually an addon migration), and
publish and adopt a new image. Adopting the same release id again reuses any
snapshot its interrupted attempt left.

## The rollback failed

The operation then fails with "release rollback failed; workshops stay in
maintenance". Maintenance stays on so nobody writes to a half-restored
database. Recover on the host:

1. Find the workshops and their snapshots:

   ```sh
   docker compose ... exec postgres psql -U postgres -d mb_control -Atc \
     "select datname from pg_database where datname like 'mb\_%\_pre\_%'"
   ```

2. Remove the runtime container. The driver treats a runtime container's image
   as the running release, so it must not survive with the new image. Then,
   for each snapshot, put the database back and the filestore with it:

   ```sh
   docker rm -f mb-control-odoo
   docker compose ... exec postgres psql -U postgres -d postgres -c \
     "drop database if exists mb_<id> with (force)" -c \
     "alter database mb_<id>_pre_<hash> rename to mb_<id>"
   docker compose ... exec docker-driver sh -c \
     'cd /odoo-data/.local/share/Odoo/filestore && test -d mb_<id>_pre_<hash> && rm -rf mb_<id> && mv mb_<id>_pre_<hash> mb_<id>'
   ```

   A database without a `_pre_` copy was never snapshotted, so it was never
   upgraded either; leave it alone.

3. Remove the maintenance marker and restart the driver. With no runtime
   container, it starts the runtime on the image of the active release, which
   is still the previous one, and republishes the routes without maintenance:

   ```sh
   docker compose ... exec docker-driver rm /routes/fleet-maintenance
   docker compose ... restart docker-driver
   ```

4. Open a workshop and check it serves. Then investigate the release.

If a database cannot be restored from its snapshot, restore that workshop from
its nightly backup instead ([failed-restore.md](failed-restore.md)).
