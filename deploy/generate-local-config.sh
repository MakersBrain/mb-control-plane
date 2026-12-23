#!/bin/sh
set -eu
environment=${1:-deploy/.env}
configuration_root=$(dirname "$environment")
if [ ! -f "$environment" ]; then
  echo "run deploy/bootstrap-local-env.sh $environment first" >&2
  exit 1
fi
if [ ! -d "$configuration_root/secrets/runtime" ]; then
  echo "$configuration_root/secrets/runtime is missing; run deploy/bootstrap-local-env.sh $environment to create a fresh local configuration" >&2
  exit 1
fi
command -v jq >/dev/null 2>&1 || { echo "jq is required" >&2; exit 1; }
set -a
. "$environment"
set +a
for name in CONTROL_RAUTHY_ADMIN_KEY CONTROL_RAUTHY_DEPLOYMENT_KEY
do
  eval "value=\${$name-}"
  case "$value" in
    @/run/secrets/*)
      leaf=${value#@/run/secrets/}
      case "$leaf" in ''|*/*|*..*) echo "unsafe secret reference for $name" >&2; exit 1;; esac
      secret_path="$configuration_root/secrets/runtime/$leaf"
      [ -f "$secret_path" ] || { echo "missing secret reference for $name" >&2; exit 1; }
      value=$(cat "$secret_path")
      export "$name=$value"
      ;;
  esac
done
case "$CONTROL_RAUTHY_ADMIN_KEY" in mb-runtime\$*) ;; *) echo "CONTROL_RAUTHY_ADMIN_KEY must be mb-runtime\$<secret>" >&2; exit 1;; esac
rauthy_key_secret=${CONTROL_RAUTHY_ADMIN_KEY#*\$}
case "$rauthy_key_secret" in *[!A-Za-z0-9]*) echo "the Rauthy API-key secret must be alphanumeric" >&2; exit 1;; esac
if [ "${#rauthy_key_secret}" -lt 64 ]; then
  echo "the Rauthy API-key secret must be at least 64 characters" >&2
  exit 1
fi
case "$CONTROL_RAUTHY_DEPLOYMENT_KEY" in mb-deployment\$*) ;; *) echo "CONTROL_RAUTHY_DEPLOYMENT_KEY must be mb-deployment\$<secret>" >&2; exit 1;; esac
rauthy_deployment_secret=${CONTROL_RAUTHY_DEPLOYMENT_KEY#*\$}
case "$rauthy_deployment_secret" in *[!A-Za-z0-9]*) echo "the Rauthy deployment API-key secret must be alphanumeric" >&2; exit 1;; esac
if [ "${#rauthy_deployment_secret}" -lt 64 ]; then
  echo "the Rauthy deployment API-key secret must be at least 64 characters" >&2
  exit 1
fi

members_origin=http://localhost:${CONTROL_WEB_PORT:-4175}
if [ -n "${PUBLIC_DOMAIN:-}" ]; then
  if ! printf '%s' "$PUBLIC_DOMAIN" | grep -Eq '^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$'; then
    echo "PUBLIC_DOMAIN must be a lowercase DNS name such as staging.makersbrain.net" >&2
    exit 1
  fi
  members_origin="https://control.$PUBLIC_DOMAIN"
  mkdir -p "$configuration_root/secrets/web"
  printf 'globalThis.__MAKERSBRAIN_CONFIG__=%s;\n' "$(jq -cn --arg domain "$PUBLIC_DOMAIN" '{
    api: ("https://control-api." + $domain),
    issuer: ("https://auth." + $domain + "/auth/v1"),
    clientId: "mb-members",
    redirectUri: ("https://control." + $domain + "/oauth/callback"),
    accountUrl: ("https://auth." + $domain)
  }')" > "$configuration_root/secrets/web/runtime-config.js.tmp"
  chmod 644 "$configuration_root/secrets/web/runtime-config.js.tmp"
  mv "$configuration_root/secrets/web/runtime-config.js.tmp" "$configuration_root/secrets/web/runtime-config.js"
  # Staging mail goes only to these synthetic recipients (comma separated).
  mkdir -p "$configuration_root/secrets/mail"
  printf '%s' "${MAIL_ALLOWED_RECIPIENTS:-}" | tr ',' '\n' | sed 's/^ *//; s/ *$//; /^$/d' \
    > "$configuration_root/secrets/mail/allowed-recipients.txt"
  chmod 644 "$configuration_root/secrets/mail/allowed-recipients.txt"
fi

mkdir -p "$configuration_root/secrets/rauthy"
jq --arg members "$members_origin" '
  map(if .id == "mb-members" then
    .redirect_uris=[$members+"/oauth/callback"] |
    .post_logout_redirect_uris=[$members+"/signed-out"] |
    .allowed_origins=[$members] | .client_uri=$members
  else . end)' deploy/rauthy/clients.json > "$configuration_root/secrets/rauthy/clients.json.tmp"
mv "$configuration_root/secrets/rauthy/clients.json.tmp" "$configuration_root/secrets/rauthy/clients.json"
chmod 600 "$configuration_root/secrets/rauthy/clients.json"
jq -n --arg secret "$rauthy_key_secret" --arg deployment_secret "$rauthy_deployment_secret" '[
  {"name":"mb-runtime","secret":{"Plain":$secret},"access":[{"group":"Users","access_rights":["read","create","update"]},{"group":"Sessions","access_rights":["read","delete"]},{"group":"Events","access_rights":["read"]}]},
  {"name":"mb-deployment","secret":{"Plain":$deployment_secret},"access":[{"group":"Clients","access_rights":["read","create","update","delete"]},{"group":"Secrets","access_rights":["read"]}]}
]' > "$configuration_root/secrets/rauthy/api_keys.json.tmp"
mv "$configuration_root/secrets/rauthy/api_keys.json.tmp" "$configuration_root/secrets/rauthy/api_keys.json"
chmod 600 "$configuration_root/secrets/rauthy/api_keys.json"
echo "generated Rauthy bootstrap manifests for $members_origin"
