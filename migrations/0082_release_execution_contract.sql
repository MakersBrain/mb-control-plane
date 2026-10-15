-- Bind recovery to durable phase evidence, not incidental version counters.
-- New releases freeze required addons and verify every backup before any upgrade.
create or replace function control.read_release_verified_restore_context(p_driver uuid) returns jsonb
language sql stable security definer set search_path=pg_catalog,control as $function$
select jsonb_build_object('driver_operation_id',p.driver_operation_id,'fleet_run_id',p.fleet_run_id,
 'candidate_manifest',candidate.manifest,'release_change_class',candidate.change_class,'publication',to_jsonb(p),'runtime',jsonb_build_object('slot',r.slot,'image_ref',r.evidence->>'runtime_deployment_ref',
 'image_config_digest',r.odoo_config_digest,'config_digest',r.evidence->>'runtime_config_digest',
 'extension_volume',r.extension_volume,'prior_runtime_role','mb_runtime_'||substr(r.odoo_subject_digest,8,16),
 'failed_runtime_role','mb_runtime_'||substr(candidate.odoo_subject_digest,8,16)),
 'tenants',(select jsonb_agg(jsonb_build_object('adoption_id',a.id,'workshop_id',a.workshop_id,'database_id',a.database_id,
 'database_ref',d.database_ref,'recovery_point_id',b.id,'storage_ref',b.storage_ref,'manifest_digest',b.manifest_digest,'format_version',b.format_version,'component_scope',to_jsonb(b.component_scope),'source_release',b.source_release,'encryption_key_id',b.encryption_key_id) order by a.workshop_id) from control.tenant_release_adoptions a
 join control.odoo_databases d on d.id=a.database_id and d.workshop_id=a.workshop_id
 join control.workshop_recovery_points b on b.id=a.backup_recovery_id
 where a.operation_id=p.control_operation_id))
from control.fleet_release_route_publications p
join control.deployment_driver_operations driver on driver.id=p.driver_operation_id
join control.release_fleet_runs fleet on fleet.id=p.fleet_run_id
join control.application_releases candidate on candidate.id=fleet.release_id
join control.runtime_release_slots r on r.runtime_key='shared-odoo' and r.state='active'
where p.driver_operation_id=p_driver and p.phase='quarantined' and p.interrupted_phase='candidate_sealed'
 and p.external_effects_started_at is not null and p.candidate_publication_started_at is null
 and p.candidate_observed_at is null and p.prior_recorded_at is not null
 and driver.state='in_progress' and driver.safe_error='runtime_outcome_unknown'
 and driver.execution_token is null and driver.lease_expires_at is null
 and fleet.state in ('preparing','paused','failed') and candidate.status in ('prepared','failed')
 and (select count(*) from control.runtime_release_slots where state='active')=1
 and not exists(select 1 from control.fleet_activation_intents where fleet_run_id=fleet.id)
 and p.snapshot_count=jsonb_array_length(fleet.tenant_snapshot)
 and p.snapshot_count=(select count(*) from control.tenant_release_adoptions where operation_id=p.control_operation_id)
 and not exists(select 1 from control.tenant_release_adoptions a
  left join control.odoo_databases d on d.id=a.database_id and d.workshop_id=a.workshop_id
  left join control.workshop_recovery_points b on b.id=a.backup_recovery_id
  where a.operation_id=p.control_operation_id and (
   a.release_id<>fleet.release_id or a.state not in ('upgrading','verifying','prepared','failed')
   or (a.state='failed' and a.failure_class not in ('release_preparation_rollback_failed','release_recovery_required'))
   or a.source_release_id is distinct from r.release_id
   or not a.evidence @> jsonb_build_object('old_runtime_access_revoked',true,'verified_recovery_point_id',a.backup_recovery_id)
   or a.started_at is null or a.activated_at is not null
   or d.id is null or d.deleted_at is not null or d.state<>'ready'
   or b.id is null or b.state<>'ready' or b.storage_ref is null or b.ready_at is null
   or b.verification_state<>'verified' or b.verified_at is null
   or b.kind<>'backup' or b.workshop_id<>a.workshop_id or b.database_id is distinct from a.database_id
   or b.source_release is distinct from a.source_release_id
   or (b.manifest_digest ~ '^[0-9a-f]{64}$') is not true
   or b.format_version is distinct from 'mb-workshop-recovery-v2'
   or b.component_scope not in (array['odoo']::text[],array['odoo','paperless']::text[])))
 and (select count(*) from control.fleet_release_route_publication_owners where driver_operation_id=p_driver)=p.snapshot_count
 and not exists(select 1 from control.fleet_release_route_publication_owners owner
  left join control.workshop_route_projection_state head using(workshop_id)
  where owner.driver_operation_id=p_driver and (head.workshop_id is null
   or head.desired_generation is distinct from owner.generation or head.applied_generation is distinct from owner.generation
   or head.desired_digest is distinct from owner.projection_digest or head.applied_digest is distinct from owner.projection_digest
   or head.desired_disposition is distinct from 'present' or head.applied_disposition is distinct from 'present'
   or head.applied_rendered_digest is distinct from owner.applied_rendered_digest
   or head.applied_fence_token is distinct from owner.applied_fence_token))
 and not exists(select 1 from jsonb_array_elements(fleet.tenant_snapshot) item where not exists(
  select 1 from control.tenant_release_adoptions a join control.odoo_databases d on d.id=a.database_id
  where a.operation_id=p.control_operation_id and a.workshop_id=(item->>'workshop_id')::uuid
   and a.database_id=(item->>'database_id')::uuid and d.database_ref=item->>'database_ref'))
$function$;

create or replace function control.read_release_preupgrade_abort_context(p_driver uuid) returns jsonb
language sql stable security definer set search_path=pg_catalog,control as $function$
select jsonb_build_object('driver_operation_id',p.driver_operation_id,'fleet_run_id',p.fleet_run_id,
 'publication',to_jsonb(p),'runtime',jsonb_build_object('slot',r.slot,'image_ref',r.evidence->>'runtime_deployment_ref',
 'image_config_digest',r.odoo_config_digest,'config_digest',r.evidence->>'runtime_config_digest',
 'extension_volume',r.extension_volume,'prior_runtime_role','mb_runtime_'||substr(r.odoo_subject_digest,8,16),
 'failed_runtime_role','mb_runtime_'||substr(candidate.odoo_subject_digest,8,16)),
 'tenants',(select jsonb_agg(jsonb_build_object('adoption_id',a.id,'workshop_id',a.workshop_id,'database_id',a.database_id,
 'database_ref',d.database_ref) order by a.workshop_id) from control.tenant_release_adoptions a
 join control.odoo_databases d on d.id=a.database_id and d.workshop_id=a.workshop_id
 where a.operation_id=p.control_operation_id))
from control.fleet_release_route_publications p
join control.deployment_driver_operations driver on driver.id=p.driver_operation_id
join control.release_fleet_runs fleet on fleet.id=p.fleet_run_id
join control.application_releases candidate on candidate.id=fleet.release_id
join control.runtime_release_slots r on r.runtime_key='shared-odoo' and r.state='active'
where p.driver_operation_id=p_driver and p.phase='quarantined' and p.interrupted_phase='candidate_sealed'
 and p.external_effects_started_at is not null and p.candidate_publication_started_at is null
 and p.candidate_observed_at is null and p.prior_recorded_at is not null
 and driver.state='in_progress' and driver.safe_error='runtime_outcome_unknown'
 and driver.execution_token is null and driver.lease_expires_at is null
 and fleet.state in ('preparing','paused','failed') and candidate.status in ('prepared','failed')
 and (select count(*) from control.runtime_release_slots where state='active')=1
 and not exists(select 1 from control.fleet_activation_intents where fleet_run_id=fleet.id)
 and p.snapshot_count=jsonb_array_length(fleet.tenant_snapshot)
 and p.snapshot_count=(select count(*) from control.tenant_release_adoptions where operation_id=p.control_operation_id)
 and not exists(select 1 from control.tenant_release_adoptions a
  left join control.odoo_databases d on d.id=a.database_id and d.workshop_id=a.workshop_id
  left join control.workshop_recovery_points b on b.id=a.backup_recovery_id
  where a.operation_id=p.control_operation_id and (
   a.release_id<>fleet.release_id
   or a.source_release_id is distinct from r.release_id
   or a.verified_at is not null or a.activated_at is not null
   or d.id is null or d.deleted_at is not null or d.state<>'ready'
   or b.id is null
   or not (
    (a.state='failed' and a.version=4 and a.failure_class='release_preparation_rollback_failed'
     and a.evidence=jsonb_build_object('old_runtime_access_revoked',true)
     and a.started_at is not null and b.state='queued' and b.storage_ref is null
     and b.ready_at is null and b.verification_state='pending' and b.verified_at is null)
    or (a.evidence ? 'required_addon_versions' and not a.evidence ? 'upgrade_started'
     and a.state in ('pending','isolating','backing_up','upgrading','failed')
     and (a.state<>'failed' or a.failure_class='release_recovery_required')
     and a.evidence - array['required_addon_versions','old_runtime_access_revoked','verified_recovery_point_id'] = '{}'::jsonb)
   )))
 and (select count(*) from control.fleet_release_route_publication_owners where driver_operation_id=p_driver)=p.snapshot_count
 and not exists(select 1 from control.fleet_release_route_publication_owners owner
  left join control.workshop_route_projection_state head using(workshop_id)
  where owner.driver_operation_id=p_driver and (head.workshop_id is null
   or head.desired_generation is distinct from owner.generation or head.applied_generation is distinct from owner.generation
   or head.desired_digest is distinct from owner.projection_digest or head.applied_digest is distinct from owner.projection_digest
   or head.desired_disposition is distinct from 'present' or head.applied_disposition is distinct from 'present'
   or head.applied_rendered_digest is distinct from owner.applied_rendered_digest
   or head.applied_fence_token is distinct from owner.applied_fence_token))
 and not exists(select 1 from jsonb_array_elements(fleet.tenant_snapshot) item where not exists(
  select 1 from control.tenant_release_adoptions a join control.odoo_databases d on d.id=a.database_id
  where a.operation_id=p.control_operation_id and a.workshop_id=(item->>'workshop_id')::uuid
   and a.database_id=(item->>'database_id')::uuid and d.database_ref=item->>'database_ref'))
$function$;

CREATE OR REPLACE FUNCTION control.validate_tenant_release_transition() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'control'
    AS $$
begin
    if new.state<>old.state and not (
        (old.state='pending' and new.state in ('isolating','failed')) or
        (old.state='isolating' and new.state in ('backing_up','failed')) or
        (old.state='backing_up' and new.state in ('upgrading','failed')) or
        (old.state='upgrading' and new.state in ('verifying','failed')) or
        (old.state='verifying' and new.state in ('prepared','failed')) or
        (old.state='prepared' and new.state in ('active','restoring','failed')) or
        (old.state='active' and new.state='superseded') or
        (old.state='failed' and new.state='restoring') or
        (old.state='restoring' and new.state in ('rolled_back','failed'))
    ) then raise exception 'invalid tenant release transition % -> %',old.state,new.state using errcode='23514';
    end if;
    if new.version<>old.version+1 then raise exception 'adoption version must increment exactly once' using errcode='40001'; end if;
    new.updated_at=now();
    return new;
end $$;

create or replace function control.finish_certified_release_verified_restore(p_driver uuid,p_attempt integer,p_owner text,
 p_reconciler uuid,p_token uuid,p_fence bigint) returns table(outcome text,stored_response jsonb)
language plpgsql security definer set search_path=pg_catalog,control as $function$
declare v_resolution control.fleet_release_route_publication_recovery_resolutions%rowtype; v_digest text; v_result record;
begin
 if not exists(select 1 from control.release_verified_restore_certificates where driver_operation_id=p_driver) then
  return query select 'state_drift',null::jsonb; return; end if;
 select * into v_resolution from control.fleet_release_route_publication_recovery_resolutions
 where driver_operation_id=p_driver and claim_fence=p_fence and resolution_kind='prior';
 if not found then return query select 'resolution_absent',null::jsonb; return; end if;
 v_digest:=control.release_route_recovery_decision_digest(p_driver,v_resolution.fleet_run_id,p_fence,'prior',v_resolution.observation_evidence,v_resolution.candidate_response);
 select * into v_result from control.finish_interrupted_immutable_release_route_publication(
 p_driver,p_attempt,p_owner,p_reconciler,p_token,p_fence,'prior',v_digest);
 if v_result.outcome='not_applied' then
  update control.tenant_release_adoptions set state='failed',version=version+1,failure_class='release_recovery_required'
   where operation_id=(select control_operation_id from control.fleet_release_route_publications where driver_operation_id=p_driver) and state in ('pending','isolating','backing_up','upgrading','verifying','prepared');
  update control.tenant_release_adoptions set state='restoring',version=version+1
   where operation_id=(select control_operation_id from control.fleet_release_route_publications where driver_operation_id=p_driver) and state='failed';
  update control.tenant_release_adoptions set state='rolled_back',version=version+1,
   evidence=evidence||jsonb_build_object('verified_backup_restore',jsonb_build_object('driver_operation_id',p_driver,'claim_fence',p_fence,'decision_digest',v_digest))
   where operation_id=(select control_operation_id from control.fleet_release_route_publications where driver_operation_id=p_driver) and state='restoring';
  update control.release_fleet_runs set state='failed',failure_class='verified_backup_restore',updated_at=now()
   where id=v_resolution.fleet_run_id and state in ('preparing','paused','activating');
  update control.application_releases set status='failed',version=version+1
   where id=(select release_id from control.release_fleet_runs where id=v_resolution.fleet_run_id) and status='prepared';
 end if;
 return query select v_result.outcome::text,v_result.stored_response::jsonb;
end $function$;

create or replace function control.validate_application_release_transition() returns trigger
language plpgsql set search_path=pg_catalog,control as $$
begin
    if new.status<>old.status and not (
        (old.status='candidate' and new.status in ('preflighting','failed')) or
        (old.status='preflighting' and new.status in ('canary','prepared','failed')) or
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


-- Expose only a bounded fleet availability classification to the operator API.
create function control.shared_runtime_availability() returns text
language sql stable security definer set search_path=pg_catalog,control as $function$
 select case
 when exists(select 1 from control.deployment_driver_resource_leases where resource_key='runtime/shared-odoo' and state='quarantined') then 'quarantined'
 when exists(select 1 from control.deployment_driver_resource_leases where resource_key='runtime/shared-odoo' and state<>'idle') then 'maintenance'
 else 'unobserved' end
$function$;
revoke all on function control.shared_runtime_availability() from public;
do $migration$ begin if exists(select 1 from pg_roles where rolname='control_api') then
 grant execute on function control.shared_runtime_availability() to control_api;
end if; end $migration$;

-- A failed isolated rehearsal has not touched any live route or tenant database.
-- Cancel under the still-held exact authority without quarantining the live fleet.
do $migration$
declare name text; expression text;
begin
 foreach name in array array['fleet_release_route_publications_phase_check','fleet_release_route_publications_phase_shape_check','fleet_release_route_publications_terminal_check'] loop
  select pg_get_expr(conbin,conrelid) into expression from pg_constraint
   where conrelid='control.fleet_release_route_publications'::regclass and conname=name;
  execute format('alter table control.fleet_release_route_publications drop constraint %I',name);
  execute format('alter table control.fleet_release_route_publications add constraint %I check ((%s) or (phase=''cancelled'' and maintenance_publication_started_at is null and external_effects_started_at is null and candidate_publication_started_at is null))',name,expression);
 end loop;
end $migration$;
create function control.cancel_release_before_maintenance(
 p_driver uuid,p_owner uuid,p_execution uuid,p_global uuid,p_route uuid,p_fence bigint
) returns boolean language plpgsql security definer set search_path=pg_catalog,control as $function$
declare p control.fleet_release_route_publications%rowtype; changed integer;
begin
 if not control.lock_immutable_release_route_authority(p_driver,p_owner,p_execution,p_global,p_route,p_fence) then return false; end if;
 select * into p from control.fleet_release_route_publications where driver_operation_id=p_driver;
 if p.phase<>'maintenance_staging' or p.maintenance_publication_started_at is not null or p.external_effects_started_at is not null then return false; end if;
 perform 1 from control.tenant_release_adoptions where operation_id=p.control_operation_id for update;
 if exists(select 1 from control.tenant_release_adoptions where operation_id=p.control_operation_id and state<>'pending') then return false; end if;
 update control.tenant_release_adoptions set state='failed',version=version+1,failure_class='release_rehearsal_failed'
  where operation_id=p.control_operation_id;
 update control.release_fleet_runs set state='failed',failure_class='release_rehearsal_failed',updated_at=now() where id=p.fleet_run_id;
 update control.application_releases set status='failed',version=version+1 where id=(select release_id from control.release_fleet_runs where id=p.fleet_run_id) and status='prepared';
 update control.fleet_release_route_publications set phase='cancelled',safe_error='release_rehearsal_failed',updated_at=now() where driver_operation_id=p_driver;
 update control.deployment_driver_operations set state='failed',safe_error='release_rehearsal_failed',execution_token=null,lease_expires_at=null,updated_at=now() where id=p_driver;
 update control.workshop_route_application_leases set state='idle',authority_kind=null,release_publication_id=null,
  generation=null,projection_digest=null,lease_owner=null,lease_token=null,lease_expires_at=null,heartbeat_at=null,safe_error=null,updated_at=now()
  where release_publication_id=p_driver and state='held';
 get diagnostics changed=row_count;
 if changed<>p.snapshot_count then raise exception 'release cancellation route authority drifted' using errcode='40001'; end if;
 update control.deployment_driver_resource_leases set state='idle',authority_kind=null,driver_operation_id=null,
  lease_owner=null,lease_token=null,lease_expires_at=null,heartbeat_at=null,safe_error=null,updated_at=now()
  where resource_key='runtime/shared-odoo' and driver_operation_id=p_driver and state='held';
 get diagnostics changed=row_count;
 if changed<>1 then raise exception 'release cancellation global authority drifted' using errcode='40001'; end if;
 return true;
end $function$;
revoke all on function control.cancel_release_before_maintenance(uuid,uuid,uuid,uuid,uuid,bigint) from public;
do $migration$ begin if exists(select 1 from pg_roles where rolname='control_driver_ledger') then
 grant execute on function control.cancel_release_before_maintenance(uuid,uuid,uuid,uuid,uuid,bigint) to control_driver_ledger;
end if; end $migration$;

create or replace function control.validate_release_route_publication_update()
returns trigger language plpgsql set search_path=pg_catalog,control as $function$
begin
 if new.driver_operation_id<>old.driver_operation_id or new.fleet_run_id<>old.fleet_run_id
  or new.protocol_version<>old.protocol_version or new.original_instance_owner<>old.original_instance_owner
  or new.original_execution_token<>old.original_execution_token
  or new.original_global_lease_token<>old.original_global_lease_token
  or new.original_route_lease_token<>old.original_route_lease_token
  or new.original_global_fence_token<>old.original_global_fence_token
  or new.control_operation_id<>old.control_operation_id
  or new.control_operation_attempt<>old.control_operation_attempt
  or new.control_operation_lease_owner<>old.control_operation_lease_owner
  or new.target_slot<>old.target_slot or new.snapshot_count<>old.snapshot_count
  or new.maintenance_selector<>old.maintenance_selector or new.candidate_selector<>old.candidate_selector
  or new.created_at<>old.created_at then raise exception 'release route publication identity is immutable' using errcode='55000'; end if;
 if old.prior_recorded_at is not null and (new.prior_recorded_at is distinct from old.prior_recorded_at
  or new.prior_selector is distinct from old.prior_selector or new.prior_directory_device is distinct from old.prior_directory_device
  or new.prior_directory_inode is distinct from old.prior_directory_inode or new.prior_loaded_identity is distinct from old.prior_loaded_identity)
  then raise exception 'release route prior identity is immutable' using errcode='55000'; end if;
 if old.maintenance_sealed_count is not null and (new.maintenance_sealed_count is distinct from old.maintenance_sealed_count
  or new.maintenance_route_set_digest is distinct from old.maintenance_route_set_digest
  or new.maintenance_directory_device is distinct from old.maintenance_directory_device
  or new.maintenance_directory_inode is distinct from old.maintenance_directory_inode)
  then raise exception 'maintenance seal is immutable' using errcode='55000'; end if;
 if old.candidate_sealed_count is not null and (new.candidate_sealed_count is distinct from old.candidate_sealed_count
  or new.candidate_route_set_digest is distinct from old.candidate_route_set_digest
  or new.candidate_directory_device is distinct from old.candidate_directory_device
  or new.candidate_directory_inode is distinct from old.candidate_directory_inode)
  then raise exception 'candidate seal is immutable' using errcode='55000'; end if;
 if old.maintenance_publication_started_at is not null and new.maintenance_publication_started_at is distinct from old.maintenance_publication_started_at
  or old.maintenance_observed_at is not null and new.maintenance_observed_at is distinct from old.maintenance_observed_at
  or old.external_effects_started_at is not null and new.external_effects_started_at is distinct from old.external_effects_started_at
  or old.candidate_publication_started_at is not null and new.candidate_publication_started_at is distinct from old.candidate_publication_started_at
  or old.candidate_observed_at is not null and new.candidate_observed_at is distinct from old.candidate_observed_at
  or old.completed_at is not null and new.completed_at is distinct from old.completed_at
  or old.quarantined_at is not null and new.quarantined_at is distinct from old.quarantined_at then
  raise exception 'release route publication timestamps are immutable' using errcode='55000'; end if;
 if old.interrupted_phase is not null and new.interrupted_phase is distinct from old.interrupted_phase then
  raise exception 'release route interrupted phase is immutable' using errcode='55000'; end if;
 if new.maintenance_count not between old.maintenance_count and old.maintenance_count+1
   or new.candidate_count not between old.candidate_count and old.candidate_count+1 then
  raise exception 'release route record cursor is append-only' using errcode='55000'; end if;
 if not (new.phase=old.phase or (old.phase,new.phase) in (
   ('maintenance_staging','cancelled'),('maintenance_staging','maintenance_sealed'),('maintenance_sealed','maintenance_publication_started'),
   ('maintenance_publication_started','maintenance_observed'),('maintenance_observed','candidate_staging'),
   ('candidate_staging','candidate_sealed'),('candidate_sealed','candidate_publication_started'),
   ('candidate_publication_started','awaiting_worker_finalize'),('awaiting_worker_finalize','completed'),
   ('maintenance_publication_started','quarantined'),('maintenance_staging','quarantined'),
   ('maintenance_sealed','quarantined'),('maintenance_observed','quarantined'),
   ('candidate_staging','quarantined'),('candidate_sealed','quarantined'),
   ('candidate_publication_started','quarantined'),('awaiting_worker_finalize','quarantined')))
 then raise exception 'invalid release route publication transition' using errcode='55000'; end if;
 return new;
end $function$;

create or replace function control.finish_certified_release_preupgrade_abort(p_driver uuid,p_attempt integer,p_owner text,
 p_reconciler uuid,p_token uuid,p_fence bigint) returns table(outcome text,stored_response jsonb)
language plpgsql security definer set search_path=pg_catalog,control as $function$
declare v_resolution control.fleet_release_route_publication_recovery_resolutions%rowtype; v_digest text; v_result record;
begin
 if not exists(select 1 from control.release_preupgrade_abort_certificates where driver_operation_id=p_driver) then
  return query select 'state_drift',null::jsonb; return; end if;
 select * into v_resolution from control.fleet_release_route_publication_recovery_resolutions
 where driver_operation_id=p_driver and claim_fence=p_fence and resolution_kind='prior';
 if not found then return query select 'resolution_absent',null::jsonb; return; end if;
 v_digest:=control.release_route_recovery_decision_digest(p_driver,v_resolution.fleet_run_id,p_fence,'prior',v_resolution.observation_evidence,v_resolution.candidate_response);
 select * into v_result from control.finish_interrupted_immutable_release_route_publication(
 p_driver,p_attempt,p_owner,p_reconciler,p_token,p_fence,'prior',v_digest);
 if v_result.outcome='not_applied' then
  update control.tenant_release_adoptions set state='failed',version=version+1,failure_class='release_recovery_required'
   where operation_id=(select control_operation_id from control.fleet_release_route_publications where driver_operation_id=p_driver) and state in ('pending','isolating','backing_up','upgrading');
  update control.tenant_release_adoptions set state='restoring',version=version+1
   where operation_id=(select control_operation_id from control.fleet_release_route_publications where driver_operation_id=p_driver) and state='failed';
  update control.tenant_release_adoptions set state='rolled_back',version=version+1,
   evidence=evidence||jsonb_build_object('certified_preupgrade_abort',jsonb_build_object('driver_operation_id',p_driver,'claim_fence',p_fence,'decision_digest',v_digest))
   where operation_id=(select control_operation_id from control.fleet_release_route_publications where driver_operation_id=p_driver) and state='restoring';
  update control.release_fleet_runs set state='failed',failure_class='certified_preupgrade_abort',updated_at=now()
   where id=v_resolution.fleet_run_id and state in ('preparing','paused','activating');
  update control.application_releases set status='failed',version=version+1
   where id=(select release_id from control.release_fleet_runs where id=v_resolution.fleet_run_id) and status='prepared';
 end if;
 return query select v_result.outcome::text,v_result.stored_response::jsonb;
end $function$;
