#!/bin/sh
set -eu

# The driver renders every tenant route from the database into
# /routes/gen-<digest> and points /routes/current at it, and it renders again
# each time it starts. Keep whatever it rendered last, so restarting the gateway
# never drops live routes. The driver's fleet-maintenance marker also lives in
# /routes and is left alone.

# Remove the layout used before routes were rendered from the database.
rm -rf /routes/generations /routes/current.next
find /routes -maxdepth 1 -type f \( -name '*.conf' -o -name '*.tmp' -o -name '*.recovery.bak' \) -delete

# First boot: an empty generation lets nginx start before the driver.
if [ ! -d /routes/current ]; then
  mkdir -p /routes/gen-empty
  ln -sfn gen-empty /routes/current.boot
  mv -Tf /routes/current.boot /routes/current
fi
chmod 0755 /routes
