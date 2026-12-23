#!/bin/sh
# Bring the control-plane login roles to their expected attributes and
# passwords on every deploy. Safe to rerun.
set -eu

for name in \
  POSTGRES_SUPERUSER_PASSWORD CONTROL_APP_POSTGRES_PASSWORD \
  CONTROL_TENANT_API_POSTGRES_PASSWORD CONTROL_DRIVER_POSTGRES_PASSWORD
do
  eval "value=\${$name-}"
  case "$value" in
    @/run/secrets/*)
      path=${value#@}
      [ -f "$path" ] || { echo "missing secret reference for $name" >&2; exit 1; }
      value=$(cat "$path")
      export "$name=$value"
      ;;
    '') echo "$name is required" >&2; exit 1 ;;
  esac
done

export PGPASSWORD=$POSTGRES_SUPERUSER_PASSWORD
psql --set=ON_ERROR_STOP=1 --host="${PGHOST:-postgres}" --username=postgres --dbname=postgres \
  --set=control_app_password="$CONTROL_APP_POSTGRES_PASSWORD" \
  --set=control_tenant_api_password="$CONTROL_TENANT_API_POSTGRES_PASSWORD" \
  --set=control_driver_password="$CONTROL_DRIVER_POSTGRES_PASSWORD" <<'SQL'
select format('create role %I nologin', role_name)
from unnest(array['control_app','control_tenant_api','control_driver']) role_name
where not exists (select from pg_roles where rolname=role_name) \gexec

alter role control_app login nosuperuser nocreatedb nocreaterole noreplication nobypassrls password :'control_app_password';
alter role control_tenant_api login nosuperuser nocreatedb nocreaterole noreplication nobypassrls password :'control_tenant_api_password';
alter role control_driver login nosuperuser nocreatedb nocreaterole noreplication nobypassrls password :'control_driver_password';
revoke control_app from control_tenant_api;
revoke control_app from control_driver;
revoke all on database mb_control from public;
grant connect on database mb_control to control_app, control_tenant_api, control_driver;
SQL

echo "reconciled control database login identities"
