#!/bin/sh
# Development workspace role bootstrap; the application migrator grants table access.
set -eu
[ "${CONTROL_LOCAL_RELEASE_BUILDS_ENABLED:-false}" = true ] || exit 0
[ "$CONTROL_DATA_MODE" = synthetic ]
export PGPASSWORD="$(cat /run/secrets/postgres_superuser_password)"
export LOCAL_BUILDER_PASSWORD="$(cat /run/secrets/local_release_database_password)"
psql --host=postgres --username=postgres --dbname=mb_control --set=ON_ERROR_STOP=1 <<'SQL'
\getenv builder_password LOCAL_BUILDER_PASSWORD
select 'create role control_local_builder nologin'
where not exists(select 1 from pg_roles where rolname='control_local_builder') \gexec
alter role control_local_builder login password :'builder_password';
grant connect on database mb_control to control_local_builder;
SQL
