-- Bring abandoned startup publications inside the recovery envelope.
--
-- Recovery is entered through `phase='quarantined'`: that transition is what
-- records `interrupted_phase`, releases the leases coherently and makes a
-- publication visible to
-- `control.discover_interrupted_route_set_startup_publications`.
--
-- `control.quarantine_route_set_startup_publication` can only be called by the
-- live holder: it requires the global lease to be `held` with the caller's
-- exact tokens, and refuses a `staging` or `sealed` publication whose leases
-- have not expired. Both rules are right on their own -- a live holder must
-- never be trampled -- but together they leave a gap. A driver whose startup
-- effect fails aborts immediately, while its lease is still fresh, so the
-- quarantine is refused and the publication stays in `staging`. When the lease
-- later expires and another boot reclaims it, the lease becomes `quarantined`
-- while the publication is still `staging`, and from there nothing can move
-- it: quarantine needs a `held` lease, and discovery only sees `quarantined`
-- publications.
--
-- The publication is then permanently outside recovery, and its quarantined
-- global lease keeps `control.guard_route_set_fleet_membership` fencing every
-- workshop insert. Today the only escape is rebuilding the database.
--
-- Close it with an abandonment path. An abandoned publication is one that is
-- pre-terminal and provably has no live holder: its global lease is either
-- already quarantined for this publication, or expired. Quarantining it then
-- performs exactly the transition the holder would have performed, so the
-- existing claim, recovery and terminal machinery applies unchanged. Nothing
-- here can touch a publication whose authority is still live.

create function control.discover_abandoned_route_set_startup_publications(p_limit integer)
returns table(publication_id uuid)
language sql stable security definer set search_path=pg_catalog,control as $function$
 select publication.publication_id
 from control.workshop_route_set_publications publication
 join control.deployment_driver_resource_leases global
  on global.resource_key='runtime/shared-odoo'
  and global.route_set_publication_id=publication.publication_id
 where publication.publication_kind='startup'
  and publication.phase in ('staging','sealed','publication_started','observed')
  and publication.recovery_terminal_at is null
  and (global.state='quarantined' or coalesce(global.lease_expires_at<=now(),true))
  and p_limit between 1 and 100
 order by publication.publication_id limit p_limit
$function$;

create function control.abandon_route_set_startup_publication(p_publication_id uuid)
returns text
language plpgsql security definer set search_path=pg_catalog,control as $function$
declare v_publication control.workshop_route_set_publications%rowtype;
 v_global control.deployment_driver_resource_leases%rowtype;
 v_effect control.workshop_route_effect_runs%rowtype;
 v_changed integer;
begin
 if p_publication_id is null then return 'invalid'; end if;
 perform 1 from control.route_set_publication_protocol_state where singleton for update;
 select * into v_publication from control.workshop_route_set_publications
  where publication_id=p_publication_id and publication_kind='startup' for update;
 if not found then return 'not_found'; end if;
 select * into v_global from control.deployment_driver_resource_leases
  where resource_key='runtime/shared-odoo' for update;
 perform 1 from control.workshop_route_application_leases
  where route_set_publication_id=p_publication_id order by workshop_id for update;
 select * into v_effect from control.workshop_route_effect_runs
  where id=v_publication.startup_effect_run_id for update;
 perform 1 from control.workshop_route_effect_reservations
  where effect_run_id=v_effect.id order by workshop_id for update;
 if v_publication.phase='quarantined' then return 'already_quarantined'; end if;
 if v_publication.phase not in ('staging','sealed','publication_started','observed') then
  return 'not_recoverable';
 end if;
 if v_global.route_set_publication_id is distinct from p_publication_id then
  return 'authority_reassigned';
 end if;
 -- Abandonment is only ever an answer for a publication no process still
 -- holds. A held lease that has not expired belongs to a live driver.
 if v_global.state='held' and coalesce(v_global.lease_expires_at>now(),false) then
  return 'authority_live';
 end if;

 update control.deployment_driver_resource_leases set state='quarantined',lease_token=null,
  lease_expires_at=null,quarantined_at=coalesce(quarantined_at,now()),
  safe_error='runtime_outcome_unknown',updated_at=now()
 where resource_key='runtime/shared-odoo' and route_set_publication_id=p_publication_id
  and state<>'quarantined';
 update control.workshop_route_application_leases set state='quarantined',lease_token=null,
  lease_expires_at=null,quarantined_at=coalesce(quarantined_at,now()),
  safe_error='route_set_publication_outcome_unknown',updated_at=now()
 where route_set_publication_id=p_publication_id and state<>'quarantined';
 update control.workshop_route_effect_reservations set state='quarantined',updated_at=now()
 where effect_run_id=v_effect.id and state in ('reserved','candidate');
 update control.workshop_route_effect_runs set state='quarantined',instance_owner=null,
  execution_token=null,global_lease_token=null,route_lease_token=null,lease_expires_at=null,
  safe_error='runtime_outcome_unknown',finished_at=coalesce(finished_at,now()),updated_at=now()
 where id=v_effect.id and state in ('reserved','effects_started');
 update control.deployment_driver_operations set safe_error='runtime_outcome_unknown',
  execution_token=null,lease_expires_at=null,updated_at=now()
 where id=v_publication.driver_operation_id and state='in_progress';

 update control.workshop_route_set_publications set interrupted_phase=phase,phase='quarantined',
  quarantined_at=now(),safe_error='route_set_publication_outcome_unknown',
  recovery_eligible_at=now(),
  recovery_write_eligible=(publication_started_at is null and phase in ('staging','sealed')),
  updated_at=now() where publication_id=p_publication_id and phase=v_publication.phase;
 get diagnostics v_changed=row_count;
 if v_changed<>1 then raise exception 'abandoned startup quarantine drifted' using errcode='40001'; end if;
 return 'quarantined';
end $function$;

comment on function control.discover_abandoned_route_set_startup_publications(integer) is
 'Startup publications that are pre-terminal and whose global authority is gone.';
comment on function control.abandon_route_set_startup_publication(uuid) is
 'Quarantines a startup publication no process still holds, so the ordinary '
 'recovery machinery can claim it. Refuses while authority is live.';

revoke all on function control.discover_abandoned_route_set_startup_publications(integer) from public;
revoke all on function control.abandon_route_set_startup_publication(uuid) from public;

do $$
begin
 if exists(select 1 from pg_roles where rolname='control_driver_ledger') then
  grant execute on function control.discover_abandoned_route_set_startup_publications(integer),
   control.abandon_route_set_startup_publication(uuid) to control_driver_ledger;
 end if;
end $$;
