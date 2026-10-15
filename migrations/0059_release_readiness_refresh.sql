-- Readiness binds mutable fleet inputs to the checks the operator approves.
create function control.release_readiness_inputs() returns jsonb
language sql stable set search_path=pg_catalog,control as $$
select jsonb_build_object(
    'registry', (select jsonb_build_object('version',version,'source_digest',source_digest)
                 from control.capability_registry_versions where active),
    'active_sources', coalesce((select jsonb_agg(release_id order by release_id)
        from (select distinct release_id from control.tenant_release_adoptions where state='active') sources), '[]'::jsonb),
    'tenants', coalesce((select jsonb_agg(jsonb_build_object(
        'workshop_id',w.id,'database_id',d.id,'database_ref',d.database_ref,
        'modules',coalesce((select jsonb_agg(jsonb_build_object('key',m.module_key,'state',m.state)
            order by m.module_key) from control.workshop_modules m where m.workshop_id=w.id),'[]'::jsonb)
        ) order by w.created_at,w.id)
        from control.workshops w join control.odoo_databases d on d.workshop_id=w.id
        where w.status<>'deleted' and d.kind='primary' and d.deleted_at is null),'[]'::jsonb)
);
$$;
revoke all on function control.release_readiness_inputs() from public;
do $$ begin
    if exists(select 1 from pg_roles where rolname='control_api') then
        grant execute on function control.release_readiness_inputs() to control_api;
    end if;
    if exists(select 1 from pg_roles where rolname='control_release_worker') then
        grant execute on function control.release_readiness_inputs() to control_release_worker;
        grant insert on control.audit_events to control_release_worker;
    end if;
end $$;

create or replace function control.validate_application_release_transition() returns trigger
language plpgsql set search_path=pg_catalog,control as $$
begin
    if new.status<>old.status and not (
        (old.status='candidate' and new.status in ('preflighting','failed')) or
        (old.status='preflighting' and new.status in ('canary','failed')) or
        (old.status='canary' and new.status in ('prepared','failed')) or
        (old.status='prepared' and new.status in ('active','failed','preflighting')) or
        (old.status='active' and new.status='retained')
    ) then raise exception 'invalid application release transition % -> %',old.status,new.status using errcode='23514';
    end if;
    if new.version<>old.version+1 then raise exception 'release version must increment exactly once' using errcode='40001'; end if;
    new.updated_at=now();
    return new;
end $$;
