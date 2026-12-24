-- Rights the services use but their database roles never had. Tests ran as the
-- schema owner, so only a real server showed it. `sql_privileges` now checks
-- every statement in the code against the role that runs it.
--
-- PostgreSQL grants a row lock, and ON CONFLICT DO UPDATE, only to a role that
-- may update a column. Each grant below names one column that carries no
-- authority, so the role can lock the row but not change what it means.
do $grants$
begin
    if exists (select 1 from pg_roles where rolname = 'control_driver') then
        -- A release lists the live workshops it has to upgrade.
        grant select (id, status) on table control.workshops to control_driver;
    end if;
    if exists (select 1 from pg_roles where rolname = 'control_tenant_api') then
        -- Queueing work replays an existing key by setting it to itself.
        grant update (idempotency_key) on table control.operations to control_tenant_api;
        -- Enabling a module locks the plan and release it was checked against.
        grant update (updated_at) on table control.entitlements to control_tenant_api;
        grant update (updated_at) on table control.tenant_release_adoptions to control_tenant_api;
    end if;
    if exists (select 1 from pg_roles where rolname = 'control_app') then
        -- A member reading an operation, or filing a privacy request, locks the
        -- membership that allows it.
        grant update (created_at) on table control.memberships to control_app;
    end if;
end
$grants$;
