#!/usr/bin/env bash
# Called by configure-workspace: development keys persist across workspace rebuilds.
set -euo pipefail
umask 077
workspace_config=$1
local_root="$workspace_config/runtime/local-release"
mkdir -p "$local_root/keys" "$local_root/builds"
if [ ! -f "$local_root/keys/cosign.key" ]; then
  docker run --rm --user "$(id -u):$(id -g)" \
    --env COSIGN_PASSWORD= --volume "$local_root/keys:/keys" --workdir /keys \
    ghcr.io/sigstore/cosign/cosign:v3.0.6@sha256:de9c65609e6bde17e6b48de485ee788407c9502fa08b8f4459f595b21f56cd00 \
    generate-key-pair >&2
fi
test -s "$local_root/keys/cosign.pub"
chmod 0600 "$local_root/keys/cosign.key"
chmod 0444 "$local_root/keys/cosign.pub"
python3 - "$local_root" <<'PY'
import pathlib
import secrets
import sys
root = pathlib.Path(sys.argv[1])
password = root / 'database-password'
if not password.exists():
    password.write_text(secrets.token_hex(32))
password.chmod(0o600)
url = root / 'database-url'
url.write_text('postgresql://control_local_builder:' + password.read_text().strip() + '@postgres:5432/mb_control')
url.chmod(0o600)
PY
