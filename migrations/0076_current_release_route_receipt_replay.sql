-- Preserve the real completed release authority when its route remains current.
-- A new reconciliation may request a projection that is already applied.
-- Reuse its real completed receipt only while the current desired state and
-- the exact applied driver evidence still agree, under the new operation lease.
create or replace function control.read_current_route_projection_receipt(
 p_operation_id uuid,p_attempt integer,p_owner text,p_workshop_id uuid,
 p_generation bigint,p_digest text,p_disposition text
) returns table(outcome text,publication_id uuid,driver_operation_id uuid,response jsonb)
language plpgsql security definer set search_path=pg_catalog,control as $function$
declare
 v_operation control.operations%rowtype;
 v_global control.deployment_driver_resource_leases%rowtype;
 v_lease control.workshop_route_application_leases%rowtype;
 v_state control.workshop_route_projection_state%rowtype;
 v_driver control.deployment_driver_operations%rowtype;
 v_publication control.workshop_route_set_publications%rowtype;
 v_release_receipt record;
begin
 select * into v_operation from control.operations where id=p_operation_id for share;
 if not found or v_operation.workshop_id is distinct from p_workshop_id
  or v_operation.state<>'in_flight' or v_operation.attempt is distinct from p_attempt
  or v_operation.leased_by is distinct from p_owner or (v_operation.lease_expires_at>clock_timestamp()) is not true
  or not ((v_operation.kind='tenant.provision' and v_operation.queue='tenant-provisioning')
   or (v_operation.kind in ('tenant.reconcile','module.enable','module.restrict','webshop-domain.reconcile')
     and v_operation.queue='tenant-reconciliation')
   or (v_operation.kind='tenant.lifecycle' and v_operation.queue='tenant-lifecycle')) then
  return query select 'absent',null::uuid,null::uuid,null::jsonb; return;
 end if;
 perform 1 from control.route_set_publication_protocol_state where singleton for share;
 select * into v_global from control.deployment_driver_resource_leases
  where resource_key='runtime/shared-odoo' for share;
 select * into v_lease from control.workshop_route_application_leases
  where workshop_id=p_workshop_id for share;
 select * into v_state from control.workshop_route_projection_state
  where workshop_id=p_workshop_id for share;
 if not exists(select 1 from control.route_set_publication_protocol_state
    where singleton and mode='generation_v1' and normal_ready and recovery_ready and startup_ready and release_ready)
  or v_global.state is distinct from 'idle' or v_lease.state is distinct from 'idle'
  or v_state.desired_generation is distinct from p_generation
  or v_state.desired_digest is distinct from p_digest
  or v_state.desired_disposition is distinct from p_disposition
  or v_state.applied_generation is distinct from p_generation
  or v_state.applied_digest is distinct from p_digest
  or v_state.applied_disposition is distinct from p_disposition
  or ((v_state.applied_driver_operation_id is not null)=(v_state.applied_effect_run_id is not null)) then
  return query select 'absent',null::uuid,null::uuid,null::jsonb; return;
 end if;
 if v_state.applied_effect_run_id is not null then
  select publication.* into v_publication from control.workshop_route_set_publications publication
   where publication.startup_effect_run_id=v_state.applied_effect_run_id
    and publication.publication_kind='startup' and publication.phase='completed' for share;
  if not found or not exists (
   select 1 from control.workshop_route_set_publication_snapshot snapshot
   join control.workshop_route_set_publication_records record
    on record.publication_id=snapshot.publication_id and record.workshop_id=snapshot.workshop_id
   join control.workshop_route_set_startup_runtime_snapshot runtime
    on runtime.publication_id=snapshot.publication_id and runtime.workshop_id=snapshot.workshop_id
   join control.workshop_route_effect_runs effect on effect.id=v_state.applied_effect_run_id
   where snapshot.publication_id=v_publication.publication_id and snapshot.workshop_id=p_workshop_id
    and effect.state='succeeded' and snapshot.generation=p_generation
    and snapshot.projection_digest=p_digest and snapshot.disposition=p_disposition
    and record.generation=p_generation and record.projection_digest=p_digest
    and record.disposition=p_disposition and record.rendered_digest=v_state.applied_rendered_digest
    and runtime.route_fence_token=v_state.applied_fence_token
    and runtime.runtime_outcome in ('ready','absent')) then
   return query select 'absent',null::uuid,null::uuid,null::jsonb; return;
  end if;
  return query select 'completed',v_publication.publication_id,null::uuid,
   jsonb_build_object('outcome','replayed','workshop_id',p_workshop_id,
    'route_evidence',jsonb_build_object('effect_run_id',v_state.applied_effect_run_id,
      'workshop_id',p_workshop_id,'route_generation',p_generation,'projection_digest',p_digest,
      'disposition',p_disposition,'rendered_digest',v_state.applied_rendered_digest,
      'route_fence_token',v_state.applied_fence_token),
    'route_set_evidence',jsonb_build_object('protocol_version',v_publication.protocol_version,
      'publication_id',v_publication.publication_id,'publication_kind','startup',
      'selector',v_publication.selector,'route_set_digest',v_publication.route_set_digest,
      'snapshot_count',v_publication.snapshot_count,'present_count',v_publication.sealed_present_count,
      'global_fence_token',v_publication.original_global_fence_token,
      'directory_device',v_publication.candidate_directory_device,'directory_inode',v_publication.candidate_directory_inode));
  return;
 end if;
 select * into v_driver from control.deployment_driver_operations
  where id=v_state.applied_driver_operation_id for share;
 if v_driver.action='release' and v_driver.state='succeeded' and p_disposition='present' then
  select completion.* into v_release_receipt
  from control.fleet_release_route_publication_completions completion
  join control.fleet_release_route_publications publication using(driver_operation_id,fleet_run_id)
  join control.fleet_release_route_publication_owners owner using(driver_operation_id)
  join control.fleet_release_route_publication_records record
   on record.driver_operation_id=owner.driver_operation_id and record.workshop_id=owner.workshop_id
   and record.overlay_kind='candidate'
  where completion.driver_operation_id=v_driver.id and publication.phase='completed'
   and completion.stored_response=v_driver.response
   and completion.candidate_selector=publication.candidate_selector
   and completion.candidate_route_set_digest=publication.candidate_route_set_digest
   and completion.original_global_fence_token=publication.original_global_fence_token
   and owner.workshop_id=p_workshop_id and owner.generation=p_generation
   and owner.projection_digest=p_digest and owner.route_fence_token=v_state.applied_fence_token
   and record.generation=p_generation and record.projection_digest=p_digest
   and record.rendered_digest=v_state.applied_rendered_digest
  for share of completion,publication,owner,record;
  if found then
   return query select 'release_completed',null::uuid,v_driver.id,
    jsonb_build_object('outcome','replayed','workshop_id',p_workshop_id,
     'route_evidence',jsonb_build_object('driver_operation_id',v_driver.id,
      'workshop_id',p_workshop_id,'route_generation',p_generation,'projection_digest',p_digest,
      'disposition','present','rendered_digest',v_state.applied_rendered_digest,
      'route_fence_token',v_state.applied_fence_token),
     'release_route_evidence',jsonb_build_object('protocol_version',1,
      'driver_operation_id',v_driver.id,'fleet_run_id',v_release_receipt.fleet_run_id,
      'overlay_kind','candidate','selector',v_release_receipt.candidate_selector,
      'route_set_digest',v_release_receipt.candidate_route_set_digest,
      'global_fence_token',v_release_receipt.original_global_fence_token,
      'target_slot',v_release_receipt.target_slot));
   return;
  end if;
 end if;
 select publication.* into v_publication from control.workshop_route_set_publications publication
  where publication.driver_operation_id=v_driver.id for share;
 if v_driver.workshop_id is distinct from p_workshop_id or v_driver.action is distinct from 'route-project'
  or v_driver.state is distinct from 'succeeded'
  or v_driver.route_generation is distinct from p_generation
  or v_driver.route_projection_digest is distinct from p_digest
  or v_driver.route_fence_token is distinct from v_state.applied_fence_token
  or v_publication.phase is distinct from 'completed'
  or v_publication.publication_kind is distinct from 'projection'
  or v_publication.final_response is null
  or v_driver.response is distinct from v_publication.final_response
  or v_publication.final_response#>>'{route_evidence,rendered_digest}' is distinct from v_state.applied_rendered_digest then
  return query select 'absent',null::uuid,null::uuid,null::jsonb; return;
 end if;
 return query select 'completed',v_publication.publication_id,v_driver.id,v_publication.final_response;
end $function$;
revoke all on function control.read_current_route_projection_receipt(uuid,integer,text,uuid,bigint,text,text) from public;
do $migration$ begin
 if exists(select 1 from pg_roles where rolname='control_driver_ledger') then
  grant execute on function control.read_current_route_projection_receipt(uuid,integer,text,uuid,bigint,text,text) to control_driver_ledger;
 end if;
end $migration$;
