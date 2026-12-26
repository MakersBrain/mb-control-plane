-- A restore checks that every person erased since the backup can be erased from
-- it again. The API asks as its tenant role, which could not call the check.
do $grants$
begin
    if exists (select 1 from pg_roles where rolname = 'control_tenant_api') then
        grant execute on function control.erasure_lookup_available(uuid) to control_tenant_api;
    end if;
end
$grants$;
