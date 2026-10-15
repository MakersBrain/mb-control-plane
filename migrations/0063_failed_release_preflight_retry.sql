-- Retrying the original failed preflight may restore readiness before any rollout.
create or replace function control.validate_application_release_transition() returns trigger
language plpgsql set search_path=pg_catalog,control as $$
begin
    if new.status<>old.status and not (
        (old.status='candidate' and new.status in ('preflighting','failed')) or
        (old.status='preflighting' and new.status in ('canary','failed')) or
        (old.status='canary' and new.status in ('prepared','failed')) or
        (old.status='prepared' and new.status in ('active','failed','preflighting')) or
        (old.status='active' and new.status='retained') or
        (old.status='failed' and new.status='preflighting'
         and not exists(select 1 from control.release_fleet_runs where release_id=old.id)
         and not exists(select 1 from control.runtime_release_slots where release_id=old.id and state='active')
         and exists(select 1 from control.operations op
          where op.id=(select latest.id from control.operations latest
           where latest.kind='odoo.release.adopt' and latest.queue='release-adoption' and latest.workshop_id is null
            and latest.payload->>'phase'='preflight' and latest.payload->>'release_id'=old.id
           order by latest.created_at desc,latest.id desc limit 1)
           and op.state='pending' and op.attempt=0))
    ) then raise exception 'invalid application release transition % -> %',old.status,new.status using errcode='23514';
    end if;
    if new.version<>old.version+1 then raise exception 'release version must increment exactly once' using errcode='40001'; end if;
    new.updated_at=now();
    return new;
end $$;
