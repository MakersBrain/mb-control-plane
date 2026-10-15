-- Exact owner cancellation before a startup candidate was published.
create table control.route_set_startup_prepublication_aborts(
 publication_id uuid primary key references control.workshop_route_set_publications(publication_id),
 prior_observation jsonb not null, candidate_absent boolean not null check(candidate_absent),
 recorded_at timestamptz not null default clock_timestamp());
create trigger route_set_startup_prepublication_aborts_immutable before update or delete
 on control.route_set_startup_prepublication_aborts for each row execute function control.reject_audit_mutation();
create or replace function control.quarantine_route_set_startup_publication(
 p_publication_id uuid,p_instance_owner uuid,p_execution_token uuid,
 p_global_lease_token uuid,p_route_lease_token uuid,p_global_fence_token bigint,
 p_safe_error text
) returns boolean language plpgsql security definer set search_path=pg_catalog,control as $function$
declare v_publication control.workshop_route_set_publications%rowtype;
 v_effect control.workshop_route_effect_runs%rowtype;
 v_global control.deployment_driver_resource_leases%rowtype;
 v_expected integer; v_exact integer; v_changed integer; v_expired boolean;
begin
 if p_safe_error is distinct from 'route_set_publication_outcome_unknown' then return false; end if;
 perform 1 from control.route_set_publication_protocol_state where singleton for update;
 select * into v_publication from control.workshop_route_set_publications
  where publication_id=p_publication_id and publication_kind='startup';
 if not found then return false; end if;
 select * into v_global from control.deployment_driver_resource_leases
  where resource_key='runtime/shared-odoo' for update;
 perform 1 from control.workshop_route_application_leases
  where route_set_publication_id=p_publication_id order by workshop_id for update;
 select * into v_effect from control.workshop_route_effect_runs
  where id=v_publication.startup_effect_run_id for update;
 perform 1 from control.workshop_route_effect_reservations
  where effect_run_id=v_effect.id order by workshop_id for update;
 select * into strict v_publication from control.workshop_route_set_publications
  where publication_id=p_publication_id for update;
 if v_publication.original_instance_owner is distinct from p_instance_owner
  or v_publication.original_execution_token is distinct from p_execution_token
  or v_publication.original_global_lease_token is distinct from p_global_lease_token
  or v_publication.original_route_lease_token is distinct from p_route_lease_token
  or v_publication.original_global_fence_token is distinct from p_global_fence_token then return false; end if;
 if v_publication.phase='quarantined' then
  select count(*) into v_exact from control.workshop_route_application_leases
   where route_set_publication_id=p_publication_id and state='quarantined'
    and lease_owner=p_instance_owner and lease_token is null and lease_expires_at is null
    and safe_error='route_set_publication_outcome_unknown';
  return v_global.state='quarantined' and v_global.route_set_publication_id=p_publication_id
   and v_effect.state='quarantined' and v_exact=v_publication.snapshot_count;
 end if;
 if v_publication.phase not in ('staging','sealed','publication_started','observed')
  or v_global.state<>'held' or v_global.authority_kind<>'route-set-publication'
  or v_global.route_set_publication_id<>p_publication_id
  or v_global.lease_owner<>p_instance_owner or v_global.lease_token<>p_global_lease_token
  or v_global.fence_token<>p_global_fence_token
  or v_effect.state not in ('reserved','effects_started')
  or v_effect.instance_owner<>p_instance_owner or v_effect.execution_token<>p_execution_token
  or v_effect.global_lease_token<>p_global_lease_token or v_effect.route_lease_token<>p_route_lease_token then
  return false;
 end if;
 select count(*) into v_expected from control.workshop_route_set_publication_snapshot
  where publication_id=p_publication_id;
 select count(*) into v_exact from control.workshop_route_set_publication_snapshot snapshot
 join control.workshop_route_set_startup_runtime_snapshot runtime
  on runtime.publication_id=snapshot.publication_id and runtime.workshop_id=snapshot.workshop_id
 join control.workshop_route_application_leases lease on lease.workshop_id=snapshot.workshop_id
 where snapshot.publication_id=p_publication_id and lease.state='held'
  and lease.authority_kind='route-set-publication' and lease.route_set_publication_id=p_publication_id
  and lease.lease_owner=p_instance_owner and lease.lease_token=p_route_lease_token
  and lease.fence_token=runtime.route_fence_token;
 if v_expected<>v_publication.snapshot_count or v_exact<>v_expected then return false; end if;
 v_expired:=v_effect.lease_expires_at<=now() or v_global.lease_expires_at<=now()
  or exists(select 1 from control.workshop_route_application_leases
   where route_set_publication_id=p_publication_id and lease_expires_at<=now());
 if v_publication.phase in ('staging','sealed') and not v_expired and not exists(
  select 1 from control.route_set_startup_prepublication_aborts where publication_id=p_publication_id and candidate_absent) then return false; end if;
 update control.deployment_driver_resource_leases set state='quarantined',lease_token=null,
  lease_expires_at=null,quarantined_at=now(),safe_error='runtime_outcome_unknown',updated_at=now()
 where resource_key='runtime/shared-odoo' and state='held' and route_set_publication_id=p_publication_id;
 get diagnostics v_changed=row_count;
 if v_changed<>1 then raise exception 'startup global quarantine drifted' using errcode='40001'; end if;
 update control.workshop_route_application_leases set state='quarantined',lease_token=null,
  lease_expires_at=null,quarantined_at=now(),safe_error='route_set_publication_outcome_unknown',updated_at=now()
 where state='held' and route_set_publication_id=p_publication_id;
 get diagnostics v_changed=row_count;
 if v_changed<>v_expected then raise exception 'startup route quarantine drifted' using errcode='40001'; end if;
 update control.workshop_route_effect_reservations set state='quarantined',updated_at=now()
 where effect_run_id=v_effect.id and state in ('reserved','candidate');
 get diagnostics v_changed=row_count;
 if v_changed<>v_expected then raise exception 'startup reservation quarantine drifted' using errcode='40001'; end if;
 update control.workshop_route_effect_runs set state='quarantined',instance_owner=null,
  execution_token=null,global_lease_token=null,route_lease_token=null,lease_expires_at=null,
  safe_error='runtime_outcome_unknown',finished_at=now(),updated_at=now()
 where id=v_effect.id and state in ('reserved','effects_started');
 get diagnostics v_changed=row_count;
 if v_changed<>1 then raise exception 'startup effect quarantine drifted' using errcode='40001'; end if;
 update control.workshop_route_set_publications set interrupted_phase=phase,phase='quarantined',
  quarantined_at=now(),safe_error=p_safe_error,recovery_eligible_at=now(),
  recovery_write_eligible=(publication_started_at is null and phase in ('staging','sealed')),
  updated_at=now() where publication_id=p_publication_id and phase=v_publication.phase;
 get diagnostics v_changed=row_count;
 if v_changed<>1 then raise exception 'startup publication quarantine drifted' using errcode='40001'; end if;
 return true;
end $function$;
create function control.abort_route_set_startup_prepublication(
 p_publication uuid,p_instance uuid,p_execution uuid,p_global_token uuid,p_route_token uuid,
 p_fence bigint,p_prior jsonb
) returns boolean language plpgsql security definer set search_path=pg_catalog,control as $function$
declare v_publication control.workshop_route_set_publications%rowtype; v_claim record;
 v_terminal record; v_token uuid:=gen_random_uuid(); v_evidence jsonb; v_resolution text; v_digest text;
begin
 perform 1 from control.route_set_publication_protocol_state where singleton for update;
 select * into v_publication from control.workshop_route_set_publications
 where publication_id=p_publication and publication_kind='startup' for update;
 if not found or v_publication.original_instance_owner is distinct from p_instance
  or v_publication.original_execution_token is distinct from p_execution
  or v_publication.original_global_lease_token is distinct from p_global_token
  or v_publication.original_route_lease_token is distinct from p_route_token
  or v_publication.original_global_fence_token is distinct from p_fence then return false; end if;
 if exists(select 1 from control.route_set_startup_prepublication_aborts audit
  join control.workshop_route_set_startup_recovery_terminals terminal using(publication_id)
  where audit.publication_id=p_publication and audit.prior_observation=p_prior and terminal.resolution_kind='prior') then return true; end if;
 if v_publication.phase not in ('staging','sealed') or v_publication.publication_started_at is not null
  or v_publication.observed_at is not null or v_publication.prior_recorded_at is null
  or jsonb_typeof(p_prior) is distinct from 'object'
  or p_prior-array['selector','directory_device','directory_inode','loaded_identity','candidate_absent']<>'{}'::jsonb
  or p_prior->'candidate_absent' is distinct from 'true'::jsonb
  or p_prior->>'selector' is distinct from v_publication.prior_selector
  or p_prior->>'directory_device' is distinct from v_publication.prior_directory_device::text
  or p_prior->>'directory_inode' is distinct from v_publication.prior_directory_inode::text
  or p_prior->'loaded_identity' is distinct from coalesce(v_publication.prior_loaded_identity,'null'::jsonb)
  or control.valid_route_set_prior_selector_identity(v_publication.prior_selector,v_publication.prior_loaded_identity) is not true then return false; end if;
 if not exists(select 1 from control.deployment_driver_resource_leases where resource_key='runtime/shared-odoo'
  and state='held' and authority_kind='route-set-publication' and route_set_publication_id=p_publication
  and lease_owner=p_instance and lease_token=p_global_token and fence_token=p_fence and lease_expires_at>clock_timestamp())
  or not exists(select 1 from control.workshop_route_effect_runs where id=v_publication.startup_effect_run_id
  and state in ('reserved','effects_started') and instance_owner=p_instance and execution_token=p_execution
  and global_lease_token=p_global_token and route_lease_token=p_route_token and global_fence_token=p_fence
  and lease_expires_at>clock_timestamp()) then return false; end if;
 insert into control.route_set_startup_prepublication_aborts(publication_id,prior_observation,candidate_absent)
 values(p_publication,p_prior,true);
 if not control.quarantine_route_set_startup_publication(p_publication,p_instance,p_execution,p_global_token,p_route_token,p_fence,'route_set_publication_outcome_unknown') then
  raise exception 'prepublication abort lost exact authority' using errcode='40001'; end if;
 select * into v_claim from control.claim_interrupted_route_set_startup_publication(p_publication,p_instance,v_token,300);
 if v_claim.outcome<>'acquired' or v_claim.claim_mode<>'write_cleanup' then
  raise exception 'prepublication abort claim failed' using errcode='40001'; end if;
 v_evidence:=jsonb_build_object('publication_id',p_publication,'resolution_kind','prior',
  'observed_selector',p_prior->'selector','observed_directory_device',p_prior->'directory_device',
  'observed_directory_inode',p_prior->'directory_inode','observed_loaded_identity',p_prior->'loaded_identity');
 v_resolution:=control.resolve_interrupted_route_set_startup_publication_observation(p_publication,p_instance,v_token,v_claim.claim_fence,'prior',v_evidence);
 if v_resolution not in ('recorded','replay') then raise exception 'prepublication abort prior proof rejected' using errcode='40001'; end if;
 v_digest:=control.route_set_startup_terminal_decision_digest(p_publication,v_claim.claim_fence,p_instance,'prior','cancel_unstarted');
 select * into v_terminal from control.finish_route_set_startup_publication_recovery(p_publication,v_claim.claim_fence,p_instance,v_token,'prior','cancel_unstarted',v_digest);
 if v_terminal.outcome<>'not_applied' then raise exception 'prepublication abort finalization rejected' using errcode='40001'; end if;
 return true;
end $function$;
revoke all on function control.abort_route_set_startup_prepublication(uuid,uuid,uuid,uuid,uuid,bigint,jsonb) from public;
do $migration$ begin
 if exists(select 1 from pg_roles where rolname='control_driver_ledger') then
  grant execute on function control.abort_route_set_startup_prepublication(uuid,uuid,uuid,uuid,uuid,bigint,jsonb) to control_driver_ledger;
 end if;
end $migration$;
