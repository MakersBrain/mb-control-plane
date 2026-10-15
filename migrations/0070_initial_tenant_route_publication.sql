-- Publish the first verified tenant route with an honest absent baseline.
-- Existing tenants still require their exact previous publication receipt.
alter table control.workshop_route_set_publication_targets
 alter column prior_applied_generation drop not null,
 alter column prior_applied_digest drop not null,
 alter column prior_applied_disposition drop not null,
 alter column prior_applied_rendered_digest drop not null,
 alter column prior_applied_fence_token drop not null,
 drop constraint workshop_route_set_publication_targets_shape_check,
 add constraint workshop_route_set_publication_targets_shape_check check (
  target_generation>0 and target_projection_digest ~ '^sha256:[0-9a-f]{64}$'
  and target_disposition in ('present','absent') and target_route_fence_token>0
  and ((prior_applied_generation is null and prior_applied_digest is null
   and prior_applied_disposition is null and prior_applied_rendered_digest is null
   and prior_applied_driver_operation_id is null and prior_applied_effect_run_id is null
   and prior_applied_fence_token is null and target_generation=1 and target_disposition='present')
  or (prior_applied_generation is not null and prior_applied_digest is not null
   and prior_applied_disposition is not null and prior_applied_rendered_digest is not null
   and prior_applied_fence_token is not null and prior_applied_generation>0
   and prior_applied_digest ~ '^sha256:[0-9a-f]{64}$'
   and prior_applied_disposition in ('present','absent')
   and prior_applied_rendered_digest ~ '^sha256:[0-9a-f]{64}$'
   and ((prior_applied_driver_operation_id is not null)<>(prior_applied_effect_run_id is not null))
   and prior_applied_fence_token>0 and target_route_fence_token>prior_applied_fence_token)));

create or replace function control.admit_route_set_publication_projection_v1(
 p_control_operation_id uuid,p_control_operation_attempt integer,p_control_operation_lease_owner text,
 p_workshop_id uuid,p_publication_kind text,p_idempotency_key text,p_request_digest text,
 p_generation bigint,p_projection_digest text,p_instance_owner uuid,p_execution_token uuid,
 p_global_lease_token uuid,p_route_lease_token uuid,p_ttl_seconds integer
) returns table(outcome text,publication_id uuid,driver_operation_id uuid,global_fence_token bigint,
 target_route_fence_token bigint,selector text,snapshot_count integer)
language plpgsql security definer set search_path=pg_catalog,control as $function$
declare v_upstream control.operations%rowtype; v_global control.deployment_driver_resource_leases%rowtype;
 v_target_lease control.workshop_route_application_leases%rowtype;
 v_target_state control.workshop_route_projection_state%rowtype; v_driver control.deployment_driver_operations%rowtype;
 v_publication control.workshop_route_set_publications%rowtype; v_publication_id uuid:=gen_random_uuid();
 v_target control.workshop_route_set_publication_targets%rowtype;
 v_driver_id uuid; v_global_fence bigint; v_route_fence bigint; v_count integer; v_exact integer;
 v_lease_count integer; v_state_count integer; v_ready_count integer; v_selected_count integer;
 v_expires timestamptz; v_exact_key boolean;
begin
 if p_publication_kind is null or p_publication_kind<>'projection'
  or p_control_operation_attempt is null or p_control_operation_attempt<=0
  or p_control_operation_lease_owner is null or btrim(p_control_operation_lease_owner)=''
  or p_idempotency_key is null or length(p_idempotency_key) not between 1 and 180
  or p_request_digest is null or p_request_digest !~ '^[0-9a-f]{64}$'
  or p_generation is null or p_generation<=0
  or p_projection_digest is null or p_projection_digest !~ '^sha256:[0-9a-f]{64}$'
  or p_instance_owner is null or p_execution_token is null or p_global_lease_token is null
  or p_route_lease_token is null or p_ttl_seconds is null
  or p_ttl_seconds not between 60 and 1200 then
  return query select 'invalid',null::uuid,null::uuid,null::bigint,null::bigint,null::text,null::integer; return;
 end if;
 v_expires:=now()+make_interval(secs=>p_ttl_seconds);
 select * into v_upstream from control.operations operation where operation.id=p_control_operation_id for update;
 if not found or v_upstream.workshop_id is distinct from p_workshop_id
  or v_upstream.state<>'in_flight' or v_upstream.attempt<>p_control_operation_attempt
  or v_upstream.leased_by is distinct from p_control_operation_lease_owner or v_upstream.lease_expires_at<=now()
  or not ((v_upstream.kind='tenant.provision' and v_upstream.queue='tenant-provisioning')
   or (v_upstream.kind in ('tenant.reconcile','module.enable','module.restrict','webshop-domain.reconcile')
       and v_upstream.queue='tenant-reconciliation')
   or (v_upstream.kind='tenant.lifecycle' and v_upstream.queue='tenant-lifecycle')) then
  return query select 'upstream_lease_lost',null::uuid,null::uuid,null::bigint,null::bigint,null::text,null::integer; return;
 end if;
 perform 1 from control.route_set_publication_protocol_state protocol where protocol.singleton for update;
 if not exists(select 1 from control.route_set_publication_protocol_state
   where singleton and mode='generation_v1' and normal_ready and recovery_ready and startup_ready and release_ready) then
  return query select 'protocol_inactive',null::uuid,null::uuid,null::bigint,null::bigint,null::text,null::integer; return;
 end if;
 select * into v_global from control.deployment_driver_resource_leases
 where resource_key='runtime/shared-odoo' for update;
 perform 1 from control.workshop_route_application_leases lease order by lease.workshop_id for update;
 perform 1 from control.workshop_route_projection_state state order by state.workshop_id for update;
 select * into v_driver from control.deployment_driver_operations operation
 where operation.workshop_id=p_workshop_id and operation.action='route-project'
  and operation.idempotency_key=p_idempotency_key for update;
 v_exact_key:=found;
 if not v_exact_key then
  select * into v_driver from control.deployment_driver_operations operation
  where operation.workshop_id=p_workshop_id and operation.route_generation=p_generation
   and operation.route_projection_digest=p_projection_digest
  order by operation.id limit 1 for update;
 end if;
 if found then
  select * into v_publication from control.workshop_route_set_publications publication
   where publication.driver_operation_id=v_driver.id for update;
  if not found then
   return query select 'legacy_receipt',null::uuid,v_driver.id,null::bigint,null::bigint,null::text,null::integer; return;
  end if;
  select * into strict v_target from control.workshop_route_set_publication_targets target
   where target.publication_id=v_publication.publication_id;
  -- Resource and execution tokens are immutable publication identity. A
  -- restarted executor must reconcile/claim in a later protocol; presenting
  -- fresh tokens here is a conflict, never a silent authority transfer.
  if not v_exact_key or v_driver.request_digest<>p_request_digest or v_driver.action<>'route-project'
   or v_driver.route_generation<>p_generation or v_driver.route_projection_digest<>p_projection_digest
   or v_publication.publication_kind<>p_publication_kind
   or v_publication.control_operation_id<>p_control_operation_id
   or v_publication.control_operation_attempt<>p_control_operation_attempt
   or v_publication.control_operation_lease_owner<>p_control_operation_lease_owner
   or v_publication.target_workshop_id<>p_workshop_id
   or v_target.target_generation<>p_generation
   or v_target.target_projection_digest<>p_projection_digest
   or v_publication.original_instance_owner<>p_instance_owner
   or v_publication.original_execution_token<>p_execution_token
   or v_publication.original_global_lease_token<>p_global_lease_token
   or v_publication.original_route_lease_token<>p_route_lease_token then
   return query select 'conflict',v_publication.publication_id,v_driver.id,
    v_publication.original_global_fence_token,null::bigint,v_publication.selector,v_publication.snapshot_count; return;
  end if;
  return query select case when control.has_route_set_publication_authority(v_publication.publication_id,
    p_instance_owner,p_execution_token,p_global_lease_token,p_route_lease_token,
    v_publication.original_global_fence_token,v_target.target_route_fence_token)
    then 'replay' else 'authority_lost' end,v_publication.publication_id,v_driver.id,
    v_publication.original_global_fence_token,v_target.target_route_fence_token,
    v_publication.selector,v_publication.snapshot_count; return;
 end if;
 if v_global.state<>'idle' then
  return query select case when v_global.state='quarantined' then 'fleet_quarantined' else 'fleet_busy' end,
   v_global.route_set_publication_id,v_global.driver_operation_id,v_global.fence_token,null::bigint,null::text,null::integer; return;
 end if;
 select * into v_target_lease from control.workshop_route_application_leases where workshop_id=p_workshop_id;
 select * into v_target_state from control.workshop_route_projection_state where workshop_id=p_workshop_id;
 select count(*) into v_count from control.workshops;
 select count(*) into v_lease_count from control.workshop_route_application_leases;
 select count(*) into v_state_count from control.workshop_route_projection_state;
 select count(*) into v_ready_count
 from control.workshops workshop
 join control.workshop_route_application_leases lease on lease.workshop_id=workshop.id
 join control.workshop_route_projection_state state on state.workshop_id=workshop.id
 where lease.state='idle'
  and ((workshop.id=p_workshop_id and workshop.status='provisioning'
    and v_upstream.kind='tenant.provision' and p_generation=1
    and state.desired_disposition='present'
    and state.applied_generation is null and state.applied_digest is null
    and state.applied_disposition is null and state.applied_rendered_digest is null
    and state.applied_fence_token is null and state.applied_driver_operation_id is null
    and state.applied_effect_run_id is null
    and not exists(select 1 from control.workshop_route_set_publication_snapshot history
      where history.workshop_id=workshop.id))
   or (state.applied_generation is not null and state.applied_digest is not null
  and state.applied_disposition is not null and state.applied_rendered_digest is not null
  and state.applied_fence_token is not null and state.applied_fence_token>0
  and ((state.applied_driver_operation_id is not null)<>(state.applied_effect_run_id is not null))));
 select count(*) into v_selected_count
 from control.workshops workshop
 join control.workshop_route_projection_state state on state.workshop_id=workshop.id
 join control.workshop_route_projections projection on projection.workshop_id=state.workshop_id
  and projection.generation=case when state.workshop_id=p_workshop_id then state.desired_generation else state.applied_generation end
  and projection.projection_digest=case when state.workshop_id=p_workshop_id then state.desired_digest else state.applied_digest end
  and projection.disposition=case when state.workshop_id=p_workshop_id then state.desired_disposition else state.applied_disposition end;
 if v_count not between 1 and 500 or v_lease_count<>v_count or v_state_count<>v_count
  or v_ready_count<>v_count or v_selected_count<>v_count or v_target_lease.state<>'idle'
  or v_target_state.desired_generation<>p_generation or v_target_state.desired_digest<>p_projection_digest then
  return query select 'fleet_not_ready',null::uuid,null::uuid,null::bigint,null::bigint,null::text,v_count; return;
 end if;
 v_global_fence:=v_global.fence_token+1;
 v_route_fence:=greatest(v_target_lease.fence_token,v_target_state.applied_fence_token)+1;
 insert into control.deployment_driver_operations(idempotency_key,workshop_id,action,request_digest,
  control_operation_id,control_operation_attempt,control_operation_lease_owner,target_key,
  execution_token,lease_expires_at,execution_attempt,route_generation,route_projection_digest,route_fence_token)
 values(p_idempotency_key,p_workshop_id,'route-project',p_request_digest,p_control_operation_id,
  p_control_operation_attempt,p_control_operation_lease_owner,'route/'||p_workshop_id::text,
  p_execution_token,v_expires,1,p_generation,p_projection_digest,v_route_fence) returning id into v_driver_id;
 insert into control.workshop_route_set_publications(publication_id,protocol_version,publication_kind,
  driver_operation_id,control_operation_id,control_operation_attempt,control_operation_lease_owner,
  original_instance_owner,original_execution_token,original_global_lease_token,original_route_lease_token,
  original_global_fence_token,target_workshop_id,selector,snapshot_count,phase,trace_parent,trace_state,correlation_id)
 values(v_publication_id,1,p_publication_kind,v_driver_id,p_control_operation_id,p_control_operation_attempt,
  p_control_operation_lease_owner,p_instance_owner,p_execution_token,p_global_lease_token,p_route_lease_token,
  v_global_fence,p_workshop_id,'generations/route-'||replace(v_publication_id::text,'-','')||'-projection',
  v_count,'staging',v_upstream.trace_parent,v_upstream.trace_state,v_upstream.correlation_id);
 insert into control.workshop_route_set_publication_targets(publication_id,workshop_id,
  prior_applied_generation,prior_applied_digest,prior_applied_disposition,prior_applied_rendered_digest,
  prior_applied_driver_operation_id,prior_applied_effect_run_id,prior_applied_fence_token,
  target_generation,target_projection_digest,target_disposition,target_route_fence_token)
 values(v_publication_id,p_workshop_id,v_target_state.applied_generation,v_target_state.applied_digest,
  v_target_state.applied_disposition,v_target_state.applied_rendered_digest,
  v_target_state.applied_driver_operation_id,v_target_state.applied_effect_run_id,v_target_state.applied_fence_token,
  v_target_state.desired_generation,v_target_state.desired_digest,v_target_state.desired_disposition,v_route_fence);
 insert into control.workshop_route_set_publication_snapshot(publication_id,workshop_id,generation,
  projection_digest,disposition,canonical_projection,baseline_applied_generation,baseline_applied_digest,
  baseline_applied_disposition,baseline_applied_rendered_digest,baseline_applied_driver_operation_id,
  baseline_applied_effect_run_id,baseline_applied_fence_token,is_target)
 select v_publication_id,state.workshop_id,
  case when state.workshop_id=p_workshop_id then state.desired_generation else state.applied_generation end,
  case when state.workshop_id=p_workshop_id then state.desired_digest else state.applied_digest end,
  case when state.workshop_id=p_workshop_id then state.desired_disposition else state.applied_disposition end,
  projection.projection,state.applied_generation,state.applied_digest,state.applied_disposition,
  state.applied_rendered_digest,state.applied_driver_operation_id,state.applied_effect_run_id,
  state.applied_fence_token,state.workshop_id=p_workshop_id
 from control.workshop_route_projection_state state
 join control.workshop_route_projections projection on projection.workshop_id=state.workshop_id
  and projection.generation=case when state.workshop_id=p_workshop_id then state.desired_generation else state.applied_generation end
  and projection.projection_digest=case when state.workshop_id=p_workshop_id then state.desired_digest else state.applied_digest end
  and projection.disposition=case when state.workshop_id=p_workshop_id then state.desired_disposition else state.applied_disposition end
 order by state.workshop_id;
 get diagnostics v_exact=row_count;
 if v_exact<>v_count then raise exception 'route-set snapshot cardinality drifted' using errcode='40001'; end if;
 update control.deployment_driver_resource_leases set state='held',authority_kind='route-set-publication',
  driver_operation_id=null,effect_run_id=null,route_set_publication_id=v_publication_id,
  fence_token=v_global_fence,lease_owner=p_instance_owner,lease_token=p_global_lease_token,
  lease_expires_at=v_expires,heartbeat_at=now(),updated_at=now()
 where resource_key='runtime/shared-odoo' and state='idle';
 if not found then raise exception 'route-set global authority drifted' using errcode='40001'; end if;
 update control.workshop_route_application_leases set state='held',authority_kind='route-set-publication',
  driver_operation_id=null,effect_run_id=null,release_publication_id=null,route_set_publication_id=v_publication_id,
  fence_token=v_route_fence,generation=p_generation,projection_digest=p_projection_digest,
  lease_owner=p_instance_owner,lease_token=p_route_lease_token,lease_expires_at=v_expires,
  heartbeat_at=now(),updated_at=now() where workshop_id=p_workshop_id and state='idle';
 if not found then raise exception 'route-set target authority drifted' using errcode='40001'; end if;
 return query select 'acquired',v_publication_id,v_driver_id,v_global_fence,v_route_fence,
  'generations/route-'||replace(v_publication_id::text,'-','')||'-projection',v_count;
end $function$;

-- Preserve NULL as an exact never-published target baseline throughout publication and recovery.

create or replace function control.validate_route_set_snapshot_scope()
returns trigger language plpgsql set search_path=pg_catalog,control as $function$
declare v_kind text;
begin
 select publication_kind into strict v_kind from control.workshop_route_set_publications
  where publication_id=new.publication_id;
 if (v_kind='startup' and (new.is_target
    or not ((new.baseline_applied_generation is null and new.baseline_applied_digest is null
      and new.baseline_applied_disposition is null and new.baseline_applied_rendered_digest is null
      and new.baseline_applied_driver_operation_id is null and new.baseline_applied_effect_run_id is null
      and new.baseline_applied_fence_token is null)
     or (new.baseline_applied_generation is not null and new.baseline_applied_digest is not null
      and new.baseline_applied_disposition is not null and new.baseline_applied_rendered_digest is not null
      and ((new.baseline_applied_driver_operation_id is not null)
       <> (new.baseline_applied_effect_run_id is not null))
      and new.baseline_applied_fence_token is not null))))
  or (v_kind<>'startup' and not (
    v_kind='projection' and new.is_target
    and new.baseline_applied_generation is null and new.baseline_applied_digest is null
    and new.baseline_applied_disposition is null and new.baseline_applied_rendered_digest is null
    and new.baseline_applied_driver_operation_id is null and new.baseline_applied_effect_run_id is null
    and new.baseline_applied_fence_token is null
   ) and (new.baseline_applied_generation is null
    or new.baseline_applied_digest is null or new.baseline_applied_disposition is null
    or new.baseline_applied_rendered_digest is null or new.baseline_applied_fence_token is null)) then
  raise exception 'route-set snapshot scope is not exact' using errcode='55000';
 end if;
 return new;
end $function$;

create or replace function control.record_route_set_publication_entry(
 p_publication_id uuid,p_instance_owner uuid,p_execution_token uuid,p_global_lease_token uuid,
 p_route_lease_token uuid,p_global_fence_token bigint,p_target_route_fence_token bigint,
 p_workshop_id uuid,p_generation bigint,p_projection_digest text,p_disposition text,
 p_applied_rendered_digest text,p_rendered_digest text
) returns text language plpgsql security definer set search_path=pg_catalog,control as $function$
declare v_publication control.workshop_route_set_publications%rowtype;
 v_snapshot control.workshop_route_set_publication_snapshot%rowtype;
 v_existing control.workshop_route_set_publication_records%rowtype; v_expected uuid;
begin
 if p_rendered_digest is null or p_rendered_digest !~ '^sha256:[0-9a-f]{64}$' then return 'invalid'; end if;
 if not control.lock_route_set_publication_authority(p_publication_id,p_instance_owner,p_execution_token,
   p_global_lease_token,p_route_lease_token,p_global_fence_token,p_target_route_fence_token) then return 'authority_lost'; end if;
 select * into v_existing from control.workshop_route_set_publication_records
 where publication_id=p_publication_id and workshop_id=p_workshop_id;
 if found then
  if v_existing.generation=p_generation and v_existing.projection_digest=p_projection_digest
   and v_existing.disposition=p_disposition
   and v_existing.applied_rendered_digest is not distinct from p_applied_rendered_digest
   and v_existing.rendered_digest=p_rendered_digest then return 'replay'; end if;
  return 'conflict';
 end if;
 select * into v_publication from control.workshop_route_set_publications
 where publication_id=p_publication_id for update;
 if v_publication.phase<>'staging' then return 'wrong_phase'; end if;
 if v_publication.prior_recorded_at is null then return 'prior_absent'; end if;
 select snapshot.workshop_id into v_expected from control.workshop_route_set_publication_snapshot snapshot
 where snapshot.publication_id=p_publication_id and not exists(
  select 1 from control.workshop_route_set_publication_records record
  where record.publication_id=snapshot.publication_id and record.workshop_id=snapshot.workshop_id)
 order by snapshot.workshop_id limit 1;
 if v_expected is distinct from p_workshop_id then return 'out_of_order'; end if;
 select * into v_snapshot from control.workshop_route_set_publication_snapshot snapshot
 where snapshot.publication_id=p_publication_id and snapshot.workshop_id=p_workshop_id
  and snapshot.generation=p_generation and snapshot.projection_digest=p_projection_digest
  and snapshot.disposition=p_disposition
  and snapshot.baseline_applied_rendered_digest is not distinct from p_applied_rendered_digest;
 if not found then return 'snapshot_drift'; end if;
 if (not v_snapshot.is_target and p_rendered_digest<>v_snapshot.baseline_applied_rendered_digest)
  or (p_disposition='absent'
   and p_rendered_digest<>'sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')
  or (v_snapshot.is_target and v_publication.publication_kind='recovery_maintenance'
   and p_disposition<>'present') then return 'render_invariant_mismatch'; end if;
 insert into control.workshop_route_set_publication_records(publication_id,workshop_id,generation,
  projection_digest,disposition,applied_rendered_digest,rendered_digest)
 values(p_publication_id,p_workshop_id,p_generation,p_projection_digest,p_disposition,
  p_applied_rendered_digest,p_rendered_digest);
 return 'recorded';
end $function$;

create or replace function control.finish_route_set_publication_projection_v1(
 p_publication_id uuid,p_instance_owner uuid,p_execution_token uuid,
 p_global_lease_token uuid,p_route_lease_token uuid,p_global_fence_token bigint,
 p_target_route_fence_token bigint
) returns table(outcome text,response jsonb)
language plpgsql security definer set search_path=pg_catalog,control as $function$
declare
 v_lookup control.workshop_route_set_publications%rowtype;
 v_upstream control.operations%rowtype;
 v_global control.deployment_driver_resource_leases%rowtype;
 v_route control.workshop_route_application_leases%rowtype;
 v_driver control.deployment_driver_operations%rowtype;
 v_publication control.workshop_route_set_publications%rowtype;
 v_target control.workshop_route_set_publication_targets%rowtype;
 v_state control.workshop_route_projection_state%rowtype;
 v_record control.workshop_route_set_publication_records%rowtype;
 v_protocol text; v_count integer; v_present integer; v_digest text;
 v_expected_identity jsonb; v_response jsonb; v_changed integer;
begin
 if p_publication_id is null or p_instance_owner is null or p_execution_token is null
  or p_global_lease_token is null or p_route_lease_token is null
  or p_global_fence_token is null or p_global_fence_token<=0
  or p_target_route_fence_token is null or p_target_route_fence_token<=0 then
  return query select 'invalid',null::jsonb; return;
 end if;
 select * into v_lookup from control.workshop_route_set_publications
  where publication_id=p_publication_id;
 if not found then return query select 'invalid',null::jsonb; return; end if;

 -- Global lock order shared by admission, renewal, quarantine and finalization.
 select * into v_upstream from control.operations where id=v_lookup.control_operation_id for update;
 select mode into strict v_protocol from control.route_set_publication_protocol_state
  where singleton for update;
 select * into v_global from control.deployment_driver_resource_leases
  where resource_key='runtime/shared-odoo' for update;
 select * into v_route from control.workshop_route_application_leases
  where workshop_id=v_lookup.target_workshop_id for update;
 select * into v_driver from control.deployment_driver_operations
  where id=v_lookup.driver_operation_id for update;
 select * into strict v_publication from control.workshop_route_set_publications
  where publication_id=p_publication_id for update;
 select * into strict v_target from control.workshop_route_set_publication_targets
  where publication_id=p_publication_id;
 select * into v_state from control.workshop_route_projection_state
  where workshop_id=v_publication.target_workshop_id for update;
 select * into v_record from control.workshop_route_set_publication_records
  where publication_id=p_publication_id and workshop_id=v_publication.target_workshop_id for update;

 if v_publication.original_instance_owner is distinct from p_instance_owner
  or v_publication.original_execution_token is distinct from p_execution_token
  or v_publication.original_global_lease_token is distinct from p_global_lease_token
  or v_publication.original_route_lease_token is distinct from p_route_lease_token
  or v_publication.original_global_fence_token is distinct from p_global_fence_token
  or v_target.target_route_fence_token is distinct from p_target_route_fence_token then
  return query select case when v_publication.phase='completed' then 'conflict'
   else 'authority_lost' end,null::jsonb; return;
 end if;
 if v_publication.phase='completed' then
  return query select 'replay',v_publication.final_response; return;
 end if;
 if v_publication.publication_kind<>'projection' then
  return query select 'invalid',null::jsonb; return;
 end if;
 if v_publication.phase<>'observed' then
  return query select 'wrong_phase',null::jsonb; return;
 end if;
 if v_protocol<>'generation_v1'
  or v_upstream.state<>'in_flight'
  or v_upstream.attempt<>v_publication.control_operation_attempt
  or v_upstream.workshop_id is distinct from v_publication.target_workshop_id
  or v_upstream.leased_by is distinct from v_publication.control_operation_lease_owner
  or v_upstream.lease_expires_at<=now()
  or not ((v_upstream.kind='tenant.provision' and v_upstream.queue='tenant-provisioning')
   or (v_upstream.kind in ('tenant.reconcile','module.enable','module.restrict','webshop-domain.reconcile')
    and v_upstream.queue='tenant-reconciliation')
   or (v_upstream.kind='tenant.lifecycle' and v_upstream.queue='tenant-lifecycle'))
  or v_driver.state<>'in_progress' or v_driver.safe_error is not null
  or v_driver.action<>'route-project'
  or v_driver.workshop_id is distinct from v_publication.target_workshop_id
  or v_driver.control_operation_id is distinct from v_publication.control_operation_id
  or v_driver.control_operation_attempt is distinct from v_publication.control_operation_attempt
  or v_driver.control_operation_lease_owner is distinct from v_publication.control_operation_lease_owner
  or v_driver.target_key is distinct from 'route/'||v_publication.target_workshop_id::text
  or v_driver.execution_token is distinct from p_execution_token
  or v_driver.lease_expires_at<=now()
  or v_global.state<>'held' or v_global.authority_kind<>'route-set-publication'
  or v_global.route_set_publication_id is distinct from p_publication_id
  or v_global.lease_owner is distinct from p_instance_owner
  or v_global.lease_token is distinct from p_global_lease_token
  or v_global.fence_token is distinct from p_global_fence_token
  or v_global.lease_expires_at<=now()
  or v_route.state<>'held' or v_route.authority_kind<>'route-set-publication'
  or v_route.route_set_publication_id is distinct from p_publication_id
  or v_route.lease_owner is distinct from p_instance_owner
  or v_route.lease_token is distinct from p_route_lease_token
  or v_route.fence_token is distinct from p_target_route_fence_token
  or v_route.lease_expires_at<=now()
  or v_route.generation is distinct from v_target.target_generation
  or v_route.projection_digest is distinct from v_target.target_projection_digest
  or v_driver.route_generation is distinct from v_target.target_generation
  or v_driver.route_projection_digest is distinct from v_target.target_projection_digest
  or v_driver.route_fence_token is distinct from p_target_route_fence_token then
  return query select 'authority_lost',null::jsonb; return;
 end if;

 select count(*),count(*) filter(where disposition='present') into v_count,v_present
  from control.workshop_route_set_publication_records where publication_id=p_publication_id;
 select control.route_set_publication_digest(p_publication_id) into v_digest;
 v_expected_identity:=jsonb_build_object('protocol_version',1,'publication_id',p_publication_id,
  'publication_kind','projection','global_fence_token',p_global_fence_token,
  'target_workshop_id',v_target.workshop_id,
  'target_route_fence_token',p_target_route_fence_token,
  'route_set_digest',v_publication.route_set_digest);
 if v_count<>v_publication.snapshot_count or v_count<>v_publication.sealed_count
  or v_present<>v_publication.sealed_present_count
  or v_digest is distinct from v_publication.route_set_digest
  or v_publication.observed_selector is distinct from v_publication.selector
  or v_publication.observed_loaded_identity is distinct from v_expected_identity
  or v_record.publication_id is null
  or v_record.generation is distinct from v_target.target_generation
  or v_record.projection_digest is distinct from v_target.target_projection_digest
  or v_record.disposition is distinct from v_target.target_disposition
  or v_record.applied_rendered_digest is distinct from v_target.prior_applied_rendered_digest then
  return query select 'authority_lost',null::jsonb; return;
 end if;

 v_response:=jsonb_build_object('outcome','applied','workshop_id',v_target.workshop_id,
  'route_evidence',jsonb_build_object(
   'driver_operation_id',v_driver.id,'workshop_id',v_target.workshop_id,
   'route_generation',v_target.target_generation,
   'projection_digest',v_target.target_projection_digest,
   'disposition',v_target.target_disposition,'rendered_digest',v_record.rendered_digest,
   'route_fence_token',v_target.target_route_fence_token),
  'route_set_evidence',jsonb_build_object(
   'protocol_version',v_publication.protocol_version,'publication_id',v_publication.publication_id,
   'publication_kind',v_publication.publication_kind,'selector',v_publication.selector,
   'route_set_digest',v_publication.route_set_digest,'snapshot_count',v_publication.snapshot_count,
   'present_count',v_publication.sealed_present_count,
   'global_fence_token',v_publication.original_global_fence_token,
   'directory_device',v_publication.candidate_directory_device,
   'directory_inode',v_publication.candidate_directory_inode));

 update control.deployment_driver_operations set state='succeeded',response=v_response,
  safe_error=null,execution_token=null,lease_expires_at=null,updated_at=now()
 where id=v_driver.id and state='in_progress' and execution_token=p_execution_token
  and lease_expires_at>now() and route_generation=v_target.target_generation
  and route_projection_digest=v_target.target_projection_digest
  and route_fence_token=p_target_route_fence_token;
 get diagnostics v_changed=row_count;
 if v_changed<>1 then raise exception 'route-set driver finalization drifted' using errcode='40001'; end if;

 update control.workshop_route_projection_state set
  applied_generation=v_target.target_generation,applied_digest=v_target.target_projection_digest,
  applied_disposition=v_target.target_disposition,
  applied_rendered_digest=v_record.rendered_digest,
  applied_driver_operation_id=v_driver.id,applied_effect_run_id=null,
  applied_fence_token=v_target.target_route_fence_token,updated_at=now()
 where workshop_id=v_target.workshop_id
  and desired_generation=v_target.target_generation
  and desired_digest=v_target.target_projection_digest
  and desired_disposition=v_target.target_disposition
  and applied_generation is not distinct from v_target.prior_applied_generation
  and applied_digest is not distinct from v_target.prior_applied_digest
  and applied_disposition is not distinct from v_target.prior_applied_disposition
  and applied_rendered_digest is not distinct from v_target.prior_applied_rendered_digest
  and applied_driver_operation_id is not distinct from v_target.prior_applied_driver_operation_id
  and applied_effect_run_id is not distinct from v_target.prior_applied_effect_run_id
  and applied_fence_token is not distinct from v_target.prior_applied_fence_token;
 get diagnostics v_changed=row_count;
 if v_changed<>1 then raise exception 'route-set target projection CAS drifted' using errcode='40001'; end if;

 update control.workshop_route_application_leases set state='idle',initialization_required=false,
  driver_operation_id=null,generation=null,projection_digest=null,lease_owner=null,lease_token=null,
  lease_expires_at=null,heartbeat_at=null,quarantined_at=null,safe_error=null,updated_at=now()
 where workshop_id=v_target.workshop_id and state='held' and authority_kind='route-set-publication'
  and route_set_publication_id=p_publication_id and lease_owner=p_instance_owner
  and lease_token=p_route_lease_token and fence_token=p_target_route_fence_token;
 get diagnostics v_changed=row_count;
 if v_changed<>1 then raise exception 'route-set target lease release drifted' using errcode='40001'; end if;

 update control.deployment_driver_resource_leases set state='idle',driver_operation_id=null,
  lease_owner=null,lease_token=null,lease_expires_at=null,heartbeat_at=null,
  quarantined_at=null,safe_error=null,updated_at=now()
 where resource_key='runtime/shared-odoo' and state='held'
  and authority_kind='route-set-publication' and route_set_publication_id=p_publication_id
  and lease_owner=p_instance_owner and lease_token=p_global_lease_token
  and fence_token=p_global_fence_token;
 get diagnostics v_changed=row_count;
 if v_changed<>1 then raise exception 'route-set global lease release drifted' using errcode='40001'; end if;

 update control.workshop_route_set_publications set phase='completed',finished_at=now(),
  final_response=v_response,updated_at=now()
 where publication_id=p_publication_id and phase='observed' and finished_at is null
  and final_response is null;
 get diagnostics v_changed=row_count;
 if v_changed<>1 then raise exception 'route-set publication completion drifted' using errcode='40001'; end if;
 return query select 'completed',v_response;
end $function$;

create or replace function control.finish_route_set_publication_recovery_projection_v1(
 p_publication_id uuid,p_resolution_claim_fence bigint,
 p_reconciliation_operation_id uuid,p_reconciliation_operation_attempt integer,
 p_reconciliation_operation_lease_owner text,p_reconciliation_owner uuid,
 p_reconciliation_token uuid,p_resolution_kind text,
 p_decision text,p_decision_digest text
) returns table(outcome text,response jsonb)
language plpgsql security definer set search_path=pg_catalog,control as $function$
declare v_lookup control.workshop_route_set_publications%rowtype;
 v_upstream control.operations%rowtype; v_reconciliation control.operations%rowtype;
 v_global control.deployment_driver_resource_leases%rowtype;
 v_route control.workshop_route_application_leases%rowtype;
 v_driver control.deployment_driver_operations%rowtype;
 v_publication control.workshop_route_set_publications%rowtype;
 v_target control.workshop_route_set_publication_targets%rowtype;
 v_state control.workshop_route_projection_state%rowtype;
 v_record control.workshop_route_set_publication_records%rowtype;
 v_resolution control.workshop_route_set_publication_resolutions%rowtype;
 v_count integer; v_present integer; v_digest text; v_changed integer;
 v_snapshot_count integer; v_drift_count integer; v_record_drift_count integer;
 v_expected_identity jsonb; v_driver_response jsonb; v_response jsonb;
 v_token_digest text; v_expected_decision_digest text; v_protocol_mode text;
begin
 if p_publication_id is null or p_resolution_claim_fence is null or p_resolution_claim_fence<=0
  or p_reconciliation_operation_id is null or p_reconciliation_operation_attempt is null
  or p_reconciliation_operation_attempt<=0 or p_reconciliation_operation_lease_owner is null
  or btrim(p_reconciliation_operation_lease_owner)='' or p_reconciliation_owner is null
  or p_reconciliation_token is null or p_resolution_kind is null
  or p_resolution_kind not in ('candidate','prior','unstarted','inconclusive')
  or p_decision is null or p_decision not in ('accept','keep_quarantined')
  or p_decision_digest is null or p_decision_digest !~ '^[0-9a-f]{64}$'
  or ((p_resolution_kind='inconclusive') is distinct from (p_decision='keep_quarantined')) then
  return query select 'invalid',null::jsonb; return;
 end if;
 select * into v_lookup from control.workshop_route_set_publications
  where publication_id=p_publication_id;
 if not found then return query select 'absent',null::jsonb; return; end if;

 -- A terminal row and its resolution are immutable. Authenticate and replay
 -- that durable receipt without consulting or locking reusable live authority.
 if v_lookup.recovery_terminal_at is not null then
  select * into v_resolution from control.workshop_route_set_publication_resolutions
   where publication_id=p_publication_id and reconciliation_claim_fence=p_resolution_claim_fence;
  v_token_digest:=encode(public.digest(convert_to('mb-route-set-reconciliation-token-v1','UTF8')
   ||uuid_send(p_reconciliation_token),'sha256'),'hex');
  if v_resolution.publication_id is not null then
   v_expected_decision_digest:=encode(public.digest(
    convert_to('mb-route-set-terminal-decision-v1','UTF8')
    ||uuid_send(p_publication_id)||int8send(p_resolution_claim_fence)
    ||uuid_send(p_reconciliation_operation_id)||int4send(p_reconciliation_operation_attempt)
    ||int4send(octet_length(convert_to(p_reconciliation_operation_lease_owner,'UTF8')))
    ||convert_to(p_reconciliation_operation_lease_owner,'UTF8')
    ||uuid_send(p_reconciliation_owner)||decode(v_token_digest,'hex')
    ||int4send(octet_length(convert_to(p_resolution_kind,'UTF8')))||convert_to(p_resolution_kind,'UTF8')
    ||int4send(octet_length(convert_to(p_decision,'UTF8')))||convert_to(p_decision,'UTF8')
    ||public.digest(convert_to(v_resolution.evidence::text,'UTF8'),'sha256'),'sha256'),'hex');
  end if;
  if v_resolution.reconciliation_owner is not distinct from p_reconciliation_owner
   and v_resolution.reconciliation_token_digest is not distinct from v_token_digest
   and p_decision_digest is not distinct from v_expected_decision_digest
   and v_lookup.recovery_terminal_claim_fence is not distinct from p_resolution_claim_fence
   and v_lookup.recovery_terminal_operation_id is not distinct from p_reconciliation_operation_id
   and v_lookup.recovery_terminal_operation_attempt is not distinct from p_reconciliation_operation_attempt
   and v_lookup.recovery_terminal_operation_lease_owner is not distinct from p_reconciliation_operation_lease_owner
   and v_lookup.recovery_terminal_kind is not distinct from p_resolution_kind
   and v_lookup.recovery_terminal_decision_digest is not distinct from p_decision_digest then
   return query select 'replay',v_lookup.recovery_terminal_response; return;
  end if;
  return query select 'conflict',null::jsonb; return;
 end if;

 -- Canonical order: both operations by UUID, protocol, global, target route,
 -- driver, publication, target, every frozen applied head by workshop UUID,
 -- every immutable record by workshop UUID, then the observation.
 perform 1 from control.operations where id in
  (v_lookup.control_operation_id,p_reconciliation_operation_id) order by id for update;
 select * into v_upstream from control.operations where id=v_lookup.control_operation_id;
 select * into v_reconciliation from control.operations where id=p_reconciliation_operation_id;
 select mode into v_protocol_mode from control.route_set_publication_protocol_state
  where singleton for update;
 select * into v_global from control.deployment_driver_resource_leases
  where resource_key='runtime/shared-odoo' for update;
 select * into v_route from control.workshop_route_application_leases
  where workshop_id=v_lookup.target_workshop_id for update;
 select * into v_driver from control.deployment_driver_operations
  where id=v_lookup.driver_operation_id for update;
 select * into strict v_publication from control.workshop_route_set_publications
  where publication_id=p_publication_id for update;
 select * into strict v_target from control.workshop_route_set_publication_targets
  where publication_id=p_publication_id;
 perform 1 from control.workshop_route_projection_state state
  join control.workshop_route_set_publication_snapshot snapshot
   on snapshot.publication_id=p_publication_id and snapshot.workshop_id=state.workshop_id
  order by state.workshop_id for update of state;
 select * into v_state from control.workshop_route_projection_state
  where workshop_id=v_publication.target_workshop_id;
 perform 1 from control.workshop_route_set_publication_records record
  where record.publication_id=p_publication_id order by record.workshop_id for update;
 select * into v_record from control.workshop_route_set_publication_records
  where publication_id=p_publication_id and workshop_id=v_publication.target_workshop_id for update;
 select * into v_resolution from control.workshop_route_set_publication_resolutions
  where publication_id=p_publication_id and reconciliation_claim_fence=p_resolution_claim_fence for update;

 v_token_digest:=encode(public.digest(convert_to('mb-route-set-reconciliation-token-v1','UTF8')
  ||uuid_send(p_reconciliation_token),'sha256'),'hex');
 if v_resolution.publication_id is not null then
  v_expected_decision_digest:=encode(public.digest(
   convert_to('mb-route-set-terminal-decision-v1','UTF8')
   ||uuid_send(p_publication_id)||int8send(p_resolution_claim_fence)
   ||uuid_send(p_reconciliation_operation_id)||int4send(p_reconciliation_operation_attempt)
   ||int4send(octet_length(convert_to(p_reconciliation_operation_lease_owner,'UTF8')))
   ||convert_to(p_reconciliation_operation_lease_owner,'UTF8')
   ||uuid_send(p_reconciliation_owner)||decode(v_token_digest,'hex')
   ||int4send(octet_length(convert_to(p_resolution_kind,'UTF8')))||convert_to(p_resolution_kind,'UTF8')
   ||int4send(octet_length(convert_to(p_decision,'UTF8')))||convert_to(p_decision,'UTF8')
   ||public.digest(convert_to(v_resolution.evidence::text,'UTF8'),'sha256'),'sha256'),'hex');
 end if;

 if v_publication.recovery_terminal_at is not null then
  if v_resolution.reconciliation_owner=p_reconciliation_owner
   and v_resolution.reconciliation_token_digest=v_token_digest
   and p_decision_digest=v_expected_decision_digest
   and v_publication.recovery_terminal_claim_fence=p_resolution_claim_fence
   and v_publication.recovery_terminal_operation_id=p_reconciliation_operation_id
   and v_publication.recovery_terminal_operation_attempt=p_reconciliation_operation_attempt
   and v_publication.recovery_terminal_operation_lease_owner=p_reconciliation_operation_lease_owner
   and v_publication.recovery_terminal_kind=p_resolution_kind
   and v_publication.recovery_terminal_decision_digest=p_decision_digest then
   return query select 'replay',v_publication.recovery_terminal_response; return;
  end if;
  return query select 'conflict',null::jsonb; return;
 end if;
 if v_protocol_mode is distinct from 'generation_v1' then
  return query select 'protocol_inactive',null::jsonb; return;
 end if;
 if v_resolution.publication_id is null
  or v_resolution.resolution_kind is distinct from p_resolution_kind
  or v_resolution.reconciliation_operation_id is distinct from p_reconciliation_operation_id
  or v_resolution.reconciliation_operation_attempt is distinct from p_reconciliation_operation_attempt
  or v_resolution.reconciliation_operation_lease_owner is distinct from p_reconciliation_operation_lease_owner
  or v_resolution.reconciliation_owner is distinct from p_reconciliation_owner
  or v_resolution.reconciliation_token_digest is distinct from v_token_digest
  or p_decision_digest is distinct from v_expected_decision_digest
  or v_resolution.evidence->>'publication_id' is distinct from p_publication_id::text
  or v_resolution.evidence->>'claim_fence' is distinct from p_resolution_claim_fence::text
  or v_resolution.evidence->>'resolution_kind' is distinct from p_resolution_kind
  or (p_resolution_kind='prior' and (
   v_publication.prior_loaded_identity is null
   or v_publication.prior_selector='generations/boot-live'
   or not control.valid_route_set_prior_selector_identity(
    v_publication.prior_selector,v_publication.prior_loaded_identity)
   or nullif(v_resolution.evidence->'observed_loaded_identity','null'::jsonb)
      is distinct from v_publication.prior_loaded_identity)) then
  return query select 'observation_mismatch',null::jsonb; return;
 end if;
 if v_reconciliation.id is null
  or v_reconciliation.workshop_id is distinct from v_publication.target_workshop_id
  or v_reconciliation.kind is distinct from 'tenant.reconcile'
  or v_reconciliation.queue is distinct from 'tenant-reconciliation'
  or v_reconciliation.state is distinct from 'in_flight'
  or v_reconciliation.attempt is distinct from p_reconciliation_operation_attempt
  or v_reconciliation.leased_by is distinct from p_reconciliation_operation_lease_owner
  or v_reconciliation.lease_expires_at<=now()
  or v_reconciliation.payload->>'route_set_publication_id' is distinct from p_publication_id::text
  or v_reconciliation.payload->>'protocol_version' is distinct from '1'
  or v_reconciliation.payload->>'route_set_resolution_claim_fence' is distinct from p_resolution_claim_fence::text
  or v_reconciliation.payload->>'route_set_resolution_kind' is distinct from p_resolution_kind
  or v_reconciliation.payload->>'route_set_terminal_decision' is distinct from p_decision
  or v_reconciliation.payload->>'route_set_terminal_decision_digest' is distinct from p_decision_digest then
  return query select 'reconciliation_lease_lost',null::jsonb; return;
 end if;
 if v_publication.phase is distinct from 'quarantined'
  or v_publication.publication_kind is distinct from 'projection'
  or v_publication.reconciliation_operation_id is not null
  or v_publication.reconciliation_owner is not null or v_publication.reconciliation_token is not null
  or v_upstream.state is distinct from 'in_flight'
  or v_upstream.attempt is distinct from v_publication.control_operation_attempt
  or v_upstream.leased_by is distinct from v_publication.control_operation_lease_owner
  or v_upstream.workshop_id is distinct from v_publication.target_workshop_id
  or not coalesce((v_upstream.kind='tenant.provision' and v_upstream.queue='tenant-provisioning')
   or (v_upstream.kind in ('tenant.reconcile','module.enable','module.restrict','webshop-domain.reconcile')
    and v_upstream.queue='tenant-reconciliation')
   or (v_upstream.kind='tenant.lifecycle' and v_upstream.queue='tenant-lifecycle'),false)
  or v_target.workshop_id is distinct from v_publication.target_workshop_id
  or v_global.state is distinct from 'quarantined'
  or v_global.authority_kind is distinct from 'route-set-publication'
  or v_global.route_set_publication_id is distinct from p_publication_id
  or v_global.lease_owner is distinct from v_publication.original_instance_owner
  or v_global.lease_token is not null or v_global.lease_expires_at is not null
  or v_global.fence_token is distinct from v_publication.original_global_fence_token
  or v_global.safe_error is distinct from 'runtime_outcome_unknown'
  or v_route.state is distinct from 'quarantined'
  or v_route.authority_kind is distinct from 'route-set-publication'
  or v_route.route_set_publication_id is distinct from p_publication_id
  or v_route.lease_owner is distinct from v_publication.original_instance_owner
  or v_route.lease_token is not null or v_route.lease_expires_at is not null
  or v_route.fence_token is distinct from v_target.target_route_fence_token
  or v_route.generation is distinct from v_target.target_generation
  or v_route.projection_digest is distinct from v_target.target_projection_digest
  or v_route.safe_error is distinct from 'route_set_publication_outcome_unknown'
  or v_driver.state is distinct from 'in_progress'
  or v_driver.safe_error is distinct from 'runtime_outcome_unknown'
  or v_driver.execution_token is not null or v_driver.lease_expires_at is not null
  or v_driver.action is distinct from 'route-project'
  or v_driver.workshop_id is distinct from v_publication.target_workshop_id
  or v_driver.control_operation_id is distinct from v_publication.control_operation_id
  or v_driver.control_operation_attempt is distinct from v_publication.control_operation_attempt
  or v_driver.control_operation_lease_owner is distinct from v_publication.control_operation_lease_owner
  or v_driver.target_key is distinct from 'route/'||v_publication.target_workshop_id::text
  or v_driver.route_generation is distinct from v_target.target_generation
  or v_driver.route_projection_digest is distinct from v_target.target_projection_digest
  or v_driver.route_fence_token is distinct from v_target.target_route_fence_token then
  return query select 'authority_inconsistent',null::jsonb; return;
 end if;

 -- Reprove the complete immutable fleet snapshot before releasing either
 -- quarantine.  The target desired head must still be the frozen generation,
 -- every applied head must still be the exact baseline captured at admission,
 -- and every staged record must still be an exact rendering of its snapshot
 -- member. Candidate terminalization may subsequently advance only the target.
 select count(*) into v_snapshot_count
 from control.workshop_route_set_publication_snapshot snapshot
 where snapshot.publication_id=p_publication_id;
 select count(*) into v_drift_count
 from control.workshop_route_set_publication_snapshot snapshot
 left join control.workshop_route_projection_state state on state.workshop_id=snapshot.workshop_id
 where snapshot.publication_id=p_publication_id and (
  state.workshop_id is null
  or (snapshot.is_target and (state.desired_generation is distinct from snapshot.generation
   or state.desired_digest is distinct from snapshot.projection_digest
   or state.desired_disposition is distinct from snapshot.disposition))
  or state.applied_generation is distinct from snapshot.baseline_applied_generation
  or state.applied_digest is distinct from snapshot.baseline_applied_digest
  or state.applied_disposition is distinct from snapshot.baseline_applied_disposition
  or state.applied_rendered_digest is distinct from snapshot.baseline_applied_rendered_digest
  or state.applied_driver_operation_id is distinct from snapshot.baseline_applied_driver_operation_id
  or state.applied_effect_run_id is distinct from snapshot.baseline_applied_effect_run_id
  or state.applied_fence_token is distinct from snapshot.baseline_applied_fence_token);
 select count(*) into v_record_drift_count
 from control.workshop_route_set_publication_records record
 left join control.workshop_route_set_publication_snapshot snapshot
  on snapshot.publication_id=record.publication_id and snapshot.workshop_id=record.workshop_id
 where record.publication_id=p_publication_id and (
  snapshot.workshop_id is null
  or record.generation is distinct from snapshot.generation
  or record.projection_digest is distinct from snapshot.projection_digest
  or record.disposition is distinct from snapshot.disposition
  or record.applied_rendered_digest is distinct from snapshot.baseline_applied_rendered_digest);
 if v_snapshot_count<>v_publication.snapshot_count or v_drift_count<>0
  or v_record_drift_count<>0
  or not exists(select 1 from control.workshop_route_set_publication_snapshot snapshot
   where snapshot.publication_id=p_publication_id and snapshot.workshop_id=v_target.workshop_id
    and snapshot.is_target and snapshot.generation=v_target.target_generation
    and snapshot.projection_digest=v_target.target_projection_digest
    and snapshot.disposition=v_target.target_disposition)
  or v_state.workshop_id is null then
 return query select 'authority_inconsistent',null::jsonb; return;
 end if;

 select count(*) into v_count from control.workshop_route_set_publication_records
 where publication_id=p_publication_id;
 if v_publication.sealed_count is not null and (
  v_count<>v_publication.sealed_count
  or control.route_set_publication_digest(p_publication_id) is distinct from v_publication.route_set_digest) then
  return query select 'authority_inconsistent',null::jsonb; return;
 end if;

 if p_resolution_kind='inconclusive' then
  return query select 'blocked',jsonb_build_object('outcome','quarantined',
   'publication_id',p_publication_id,'resolution_claim_fence',p_resolution_claim_fence,
   'resolution_kind','inconclusive','decision','keep_quarantined'); return;
 end if;

 if p_resolution_kind='candidate' then
  select count(*),count(*) filter(where disposition='present') into v_count,v_present
   from control.workshop_route_set_publication_records where publication_id=p_publication_id;
  select control.route_set_publication_digest(p_publication_id) into v_digest;
  v_expected_identity:=jsonb_build_object('protocol_version',1,'publication_id',p_publication_id,
   'publication_kind','projection','global_fence_token',v_publication.original_global_fence_token,
   'target_workshop_id',v_target.workshop_id,
   'target_route_fence_token',v_target.target_route_fence_token,
   'route_set_digest',v_publication.route_set_digest);
  if v_resolution.evidence->>'observed_selector' is distinct from v_publication.selector
   or (v_resolution.evidence->>'observed_directory_device')::bigint
      is distinct from v_publication.candidate_directory_device
   or (v_resolution.evidence->>'observed_directory_inode')::bigint
      is distinct from v_publication.candidate_directory_inode
   or nullif(v_resolution.evidence->'observed_loaded_identity','null'::jsonb)
      is distinct from v_expected_identity
   or v_count<>v_publication.snapshot_count or v_count<>v_publication.sealed_count
   or v_present<>v_publication.sealed_present_count or v_digest is distinct from v_publication.route_set_digest
   or v_record.publication_id is null
   or v_record.generation is distinct from v_target.target_generation
   or v_record.projection_digest is distinct from v_target.target_projection_digest
   or v_record.disposition is distinct from v_target.target_disposition
   or v_record.applied_rendered_digest is distinct from v_target.prior_applied_rendered_digest then
   return query select 'observation_mismatch',null::jsonb; return;
  end if;
  v_driver_response:=jsonb_build_object('outcome','applied','workshop_id',v_target.workshop_id,
   'route_evidence',jsonb_build_object('driver_operation_id',v_driver.id,
    'workshop_id',v_target.workshop_id,'route_generation',v_target.target_generation,
    'projection_digest',v_target.target_projection_digest,'disposition',v_target.target_disposition,
    'rendered_digest',v_record.rendered_digest,'route_fence_token',v_target.target_route_fence_token),
   'route_set_evidence',jsonb_build_object('protocol_version',v_publication.protocol_version,
    'publication_id',v_publication.publication_id,'publication_kind',v_publication.publication_kind,
    'selector',v_publication.selector,'route_set_digest',v_publication.route_set_digest,
    'snapshot_count',v_publication.snapshot_count,'present_count',v_publication.sealed_present_count,
    'global_fence_token',v_publication.original_global_fence_token,
    'directory_device',v_publication.candidate_directory_device,
    'directory_inode',v_publication.candidate_directory_inode));
  update control.workshop_route_projection_state set
   applied_generation=v_target.target_generation,applied_digest=v_target.target_projection_digest,
   applied_disposition=v_target.target_disposition,applied_rendered_digest=v_record.rendered_digest,
   applied_driver_operation_id=v_driver.id,applied_effect_run_id=null,
   applied_fence_token=v_target.target_route_fence_token,updated_at=now()
  where workshop_id=v_target.workshop_id
   and desired_generation=v_target.target_generation and desired_digest=v_target.target_projection_digest
   and desired_disposition=v_target.target_disposition
   and applied_generation is not distinct from v_target.prior_applied_generation and applied_digest is not distinct from v_target.prior_applied_digest
   and applied_disposition is not distinct from v_target.prior_applied_disposition
   and applied_rendered_digest is not distinct from v_target.prior_applied_rendered_digest
   and applied_driver_operation_id is not distinct from v_target.prior_applied_driver_operation_id
   and applied_effect_run_id is not distinct from v_target.prior_applied_effect_run_id
   and applied_fence_token is not distinct from v_target.prior_applied_fence_token;
  get diagnostics v_changed=row_count;
  if v_changed<>1 then raise exception 'route-set recovery applied-head CAS drifted' using errcode='40001'; end if;
  update control.deployment_driver_operations set state='succeeded',response=v_driver_response,
   safe_error=null,updated_at=now() where id=v_driver.id and state='in_progress'
   and safe_error='runtime_outcome_unknown' and execution_token is null and lease_expires_at is null;
 else
  update control.deployment_driver_operations set state='failed',response=null,
   safe_error='route_set_publication_not_applied',updated_at=now()
  where id=v_driver.id and state='in_progress' and safe_error='runtime_outcome_unknown'
   and execution_token is null and lease_expires_at is null;
 end if;
 get diagnostics v_changed=row_count;
 if v_changed<>1 then raise exception 'route-set recovery driver terminalization drifted' using errcode='40001'; end if;

 update control.workshop_route_application_leases set state='idle',initialization_required=false,
  authority_kind=null,driver_operation_id=null,effect_run_id=null,release_publication_id=null,
  route_set_publication_id=null,generation=null,projection_digest=null,lease_owner=null,
  heartbeat_at=null,quarantined_at=null,safe_error=null,updated_at=now()
 where workshop_id=v_target.workshop_id and state='quarantined'
  and authority_kind='route-set-publication' and route_set_publication_id=p_publication_id
  and fence_token=v_target.target_route_fence_token;
 get diagnostics v_changed=row_count;
 if v_changed<>1 then raise exception 'route-set recovery target release drifted' using errcode='40001'; end if;
 update control.deployment_driver_resource_leases set state='idle',authority_kind=null,
  driver_operation_id=null,effect_run_id=null,route_set_publication_id=null,lease_owner=null,
  heartbeat_at=null,quarantined_at=null,safe_error=null,updated_at=now()
 where resource_key='runtime/shared-odoo' and state='quarantined'
  and authority_kind='route-set-publication' and route_set_publication_id=p_publication_id
  and fence_token=v_publication.original_global_fence_token;
 get diagnostics v_changed=row_count;
 if v_changed<>1 then raise exception 'route-set recovery global release drifted' using errcode='40001'; end if;

 v_response:=jsonb_build_object('outcome',case when p_resolution_kind='candidate'
   then 'applied_recovered' else 'not_applied' end,'publication_id',p_publication_id,
   'driver_operation_id',v_driver.id,'target_workshop_id',v_target.workshop_id,
   'resolution_claim_fence',p_resolution_claim_fence,'resolution_kind',p_resolution_kind,
   'reconciliation_operation_id',p_reconciliation_operation_id,
   'reconciliation_operation_attempt',p_reconciliation_operation_attempt,
   'reconciliation_operation_lease_owner',p_reconciliation_operation_lease_owner,
   'decision_digest',p_decision_digest,'driver_response',v_driver_response);
 update control.workshop_route_set_publications set
  recovery_terminal_kind=p_resolution_kind,recovery_terminal_claim_fence=p_resolution_claim_fence,
  recovery_terminal_operation_id=p_reconciliation_operation_id,
  recovery_terminal_operation_attempt=p_reconciliation_operation_attempt,
  recovery_terminal_operation_lease_owner=p_reconciliation_operation_lease_owner,
  recovery_terminal_decision_digest=p_decision_digest,recovery_terminal_response=v_response,
  recovery_terminal_at=now(),updated_at=now()
 where publication_id=p_publication_id and phase='quarantined' and recovery_terminal_at is null;
 get diagnostics v_changed=row_count;
 if v_changed<>1 then raise exception 'route-set recovery terminal evidence drifted' using errcode='40001'; end if;
 return query select 'completed',v_response;
end $function$;
