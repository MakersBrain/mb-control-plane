-- Worker failure bookkeeping does not invalidate proof that no upgrade began.
-- Preserve all exact driver, adoption, backup, runtime and route checks.
create or replace function control.read_release_preupgrade_abort_context(p_driver uuid) returns jsonb
language sql stable security definer set search_path=pg_catalog,control as $function$
select jsonb_build_object('driver_operation_id',p.driver_operation_id,'fleet_run_id',p.fleet_run_id,
 'publication',to_jsonb(p),'runtime',jsonb_build_object('slot',r.slot,'image_ref',r.evidence->>'runtime_deployment_ref',
 'image_config_digest',r.odoo_config_digest,'config_digest',r.evidence->>'runtime_config_digest',
 'extension_volume',r.extension_volume,'prior_runtime_role','mb_runtime_'||substr(r.odoo_subject_digest,8,16),
 'failed_runtime_role','mb_runtime_'||substr(candidate.odoo_subject_digest,8,16)),
 'tenants',(select jsonb_agg(jsonb_build_object('workshop_id',a.workshop_id,'database_id',a.database_id,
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
   a.release_id<>fleet.release_id or a.state<>'failed' or a.version<>4
   or a.failure_class is distinct from 'release_preparation_rollback_failed'
   or a.source_release_id is distinct from r.release_id
   or a.evidence<>jsonb_build_object('old_runtime_access_revoked',true)
   or a.started_at is null or a.verified_at is not null or a.activated_at is not null
   or d.id is null or d.deleted_at is not null or d.state<>'ready'
   or b.id is null or b.state<>'queued' or b.storage_ref is not null or b.ready_at is not null
   or b.verification_state<>'pending' or b.verified_at is not null))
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

-- Permit only the existing release worker to dispatch a proven abort while its
-- ordinary failure bookkeeping remains terminal. This grants no mutation.
create function control.worker_release_preupgrade_abort_eligible(p_operation uuid)
returns boolean language sql stable security definer set search_path=pg_catalog,control as $function$
 select exists(select 1 from control.deployment_driver_resource_leases resource
 join control.deployment_driver_operations driver on driver.id=resource.driver_operation_id
 where resource.resource_key='runtime/shared-odoo' and resource.state='quarantined'
  and resource.authority_kind='release' and driver.control_operation_id=p_operation
  and control.read_release_preupgrade_abort_context(driver.id) is not null)
$function$;
revoke all on function control.worker_release_preupgrade_abort_eligible(uuid) from public;
do $migration$ begin
 if exists(select 1 from pg_roles where rolname='control_release_worker') then
  grant execute on function control.worker_release_preupgrade_abort_eligible(uuid) to control_release_worker;
 end if;
end $migration$;
