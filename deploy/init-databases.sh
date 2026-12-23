#!/bin/sh
# First boot of the control-plane PostgreSQL: create the login roles and
# databases. Schema privileges come from the control-plane migration.
set -eu

for name in \
  CONTROL_POSTGRES_PASSWORD CONTROL_APP_POSTGRES_PASSWORD \
  CONTROL_TENANT_API_POSTGRES_PASSWORD CONTROL_DRIVER_POSTGRES_PASSWORD \
  RAUTHY_POSTGRES_PASSWORD ODOO_POSTGRES_PASSWORD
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

psql --set=ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  --set=control_password="$CONTROL_POSTGRES_PASSWORD" \
  --set=control_app_password="$CONTROL_APP_POSTGRES_PASSWORD" \
  --set=control_tenant_api_password="$CONTROL_TENANT_API_POSTGRES_PASSWORD" \
  --set=control_driver_password="$CONTROL_DRIVER_POSTGRES_PASSWORD" \
  --set=rauthy_password="$RAUTHY_POSTGRES_PASSWORD" \
  --set=odoo_password="$ODOO_POSTGRES_PASSWORD" <<'SQL'
create role control login password :'control_password';
create role control_app login password :'control_app_password';
create role control_tenant_api login password :'control_tenant_api_password';
create role control_driver login password :'control_driver_password';
create role rauthy login password :'rauthy_password';
create role odoo login createdb password :'odoo_password';
create database mb_control owner control;
create database rauthy owner rauthy;
revoke all on database mb_control from public;
grant connect on database mb_control to control_app, control_tenant_api, control_driver;
revoke all on database rauthy from public;
\connect mb_control
revoke create on schema public from public;
SQL
