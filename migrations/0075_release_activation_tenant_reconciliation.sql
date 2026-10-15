-- Refresh physical service endpoints through normal tenant reconciliation after
-- the active runtime changes. The release transaction owns this durable handoff.
create function control.enqueue_activated_release_tenant_reconciliations(
 p_operation_id uuid,p_attempt integer,p_owner text,p_release_id text,p_run_id uuid
) returns integer language plpgsql security definer
set search_path=pg_catalog,control as $function$
declare v_operation control.operations%rowtype; v_tenant record; v_count integer:=0;
 v_payload jsonb; v_inserted uuid; v_expected integer;
begin
 select * into v_operation from control.operations where id=p_operation_id for update;
 if not found or v_operation.kind<>'odoo.release.adopt' or v_operation.queue<>'release-adoption'
  or v_operation.state<>'in_flight' or v_operation.attempt is distinct from p_attempt
  or v_operation.leased_by is distinct from p_owner or (v_operation.lease_expires_at>clock_timestamp()) is not true
  or v_operation.payload->>'phase' is distinct from 'adopt'
  or v_operation.payload->>'release_id' is distinct from p_release_id
  or not exists(select 1 from control.release_fleet_runs run
   join control.application_releases release on release.id=run.release_id
   where run.id=p_run_id and run.operation_id=p_operation_id and run.release_id=p_release_id
    and run.state='active' and release.status='active') then
  raise exception 'release reconciliation enqueue authority lost' using errcode='55000';
 end if;
 select jsonb_array_length(tenant_snapshot) into v_expected from control.release_fleet_runs where id=p_run_id;
 for v_tenant in
  select adoption.workshop_id,projection.projection
  from control.tenant_release_adoptions adoption
  join control.workshop_route_projection_state state on state.workshop_id=adoption.workshop_id
  join control.workshop_route_projections projection on projection.workshop_id=state.workshop_id
   and projection.generation=state.desired_generation and projection.projection_digest=state.desired_digest
   and projection.disposition='present'
  where adoption.operation_id=p_operation_id and adoption.release_id=p_release_id and adoption.state='active'
   and projection.projection->>'database_id'=adoption.database_id::text
   and state.desired_generation=state.applied_generation
   and state.desired_digest=state.applied_digest and state.applied_disposition='present'
  order by adoption.workshop_id
  for share of adoption,state,projection
 loop
  v_payload:=v_tenant.projection || jsonb_build_object('paperless_enabled',v_tenant.projection->>'paperless_mode' in ('read_write','read_only'));
  insert into control.operations(id,kind,queue,workshop_id,payload,requested_by,correlation_id,
   idempotency_key,trace_parent,trace_state)
  values(gen_random_uuid(),'tenant.reconcile','tenant-reconciliation',v_tenant.workshop_id,v_payload,null,
   v_operation.correlation_id,'release-activated:'||p_release_id||':'||v_tenant.workshop_id::text,
   v_operation.trace_parent,v_operation.trace_state)
  on conflict(kind,requested_by,idempotency_key) do update set idempotency_key=excluded.idempotency_key
   where control.operations.workshop_id=excluded.workshop_id and control.operations.payload=excluded.payload
  returning id into v_inserted;
  if v_inserted is null then raise exception 'release reconciliation enqueue conflict' using errcode='55000'; end if;
  v_count:=v_count+1;
 end loop;
 if v_count<>v_expected or v_count not between 1 and 500 then
  raise exception 'release reconciliation projection snapshot incomplete' using errcode='55000';
 end if;
 return v_count;
end $function$;
revoke all on function control.enqueue_activated_release_tenant_reconciliations(uuid,integer,text,text,uuid) from public;
do $migration$ begin
 if exists(select 1 from pg_roles where rolname='control_release_worker') then
  grant execute on function control.enqueue_activated_release_tenant_reconciliations(uuid,integer,text,text,uuid) to control_release_worker;
 end if;
end $migration$;
