-- A tenant cannot return to pending after isolation begins. Reacquire only an
-- exact fleet whose every adoption is still at that pre-effect boundary.
create table control.pending_fleet_release_recoveries (
 driver_operation_id uuid primary key references control.deployment_driver_operations(id),
 fleet_run_id uuid not null references control.release_fleet_runs(id),
 control_operation_id uuid not null references control.operations(id),
 original_fence_token bigint not null check(original_fence_token>0),
 reacquired_fence_token bigint not null check(reacquired_fence_token=original_fence_token+1),
 evidence jsonb not null check(jsonb_typeof(evidence)='object'),
 observed_runtime jsonb not null check(jsonb_typeof(observed_runtime)='object'),
 recovered_by uuid not null,
 recovered_at timestamptz not null default clock_timestamp()
);
create trigger pending_fleet_release_recoveries_immutable before update or delete
 on control.pending_fleet_release_recoveries for each row
 execute function control.reject_audit_mutation();

create function control.read_pending_fleet_release_recovery(
 p_control_operation_id uuid,p_control_operation_attempt integer,p_control_operation_owner text,
 p_fleet_run_id uuid,p_idempotency_key text,p_request_digest text
) returns jsonb language sql stable security definer set search_path=pg_catalog,control as $function$
 select jsonb_build_object('driver_operation_id',driver.id,'fleet_run_id',fleet.id,
  'fence_token',resource.fence_token,'tenant_snapshot',fleet.tenant_snapshot,
  'active_runtime',jsonb_build_object('slot',runtime.slot,'release_id',runtime.release_id,
   'image_ref',runtime.evidence->>'runtime_deployment_ref','config_digest',runtime.evidence->>'runtime_config_digest',
   'image_config_digest',runtime.odoo_config_digest,'extension_volume',runtime.extension_volume,'version',runtime.version),
  'routes',(select jsonb_agg(jsonb_build_object('workshop_id',head.workshop_id,
   'generation',head.applied_generation,'projection_digest',head.applied_digest,
   'rendered_digest',head.applied_rendered_digest,'fence_token',head.applied_fence_token,
   'driver_operation_id',head.applied_driver_operation_id,'effect_run_id',head.applied_effect_run_id)
   order by head.workshop_id) from control.workshop_route_projection_state head))
 from control.operations upstream
 join control.release_fleet_runs fleet on fleet.operation_id=upstream.id and fleet.id=p_fleet_run_id
 join control.deployment_driver_resource_leases resource on resource.resource_key='runtime/shared-odoo'
 join control.deployment_driver_operations driver on driver.id=resource.driver_operation_id
 join control.runtime_release_slots runtime on runtime.state='active' and runtime.runtime_key='shared-odoo'
 join control.application_releases candidate on candidate.id=fleet.release_id
 where upstream.id=p_control_operation_id and upstream.kind='odoo.release.adopt'
  and upstream.queue='release-adoption' and upstream.workshop_id is null
  and upstream.state='in_flight' and upstream.attempt=p_control_operation_attempt
  and upstream.leased_by=p_control_operation_owner and upstream.lease_expires_at>clock_timestamp()
  and upstream.payload->>'phase'='adopt' and upstream.payload->>'release_id'=fleet.release_id
  and resource.state='quarantined' and resource.authority_kind='release'
  and resource.lease_expires_at is null
  and driver.action='release' and driver.state='in_progress'
  and driver.safe_error='runtime_outcome_unknown' and driver.execution_token is null
  and driver.lease_expires_at is null and driver.execution_attempt=1
  and driver.control_operation_id=upstream.id and driver.idempotency_key=p_idempotency_key
  and driver.request_digest=p_request_digest and driver.target_key='fleet/'||fleet.id::text
  and driver.release_executor_protocol_version=1
  and driver.release_route_snapshot_protocol_version is null
  and fleet.state='preparing' and fleet.driver_fence_token=resource.fence_token
  and fleet.target_slot is null and fleet.evidence='{}'::jsonb and candidate.status='prepared'
  and jsonb_array_length(fleet.tenant_snapshot) between 1 and 500
  and (select count(*) from control.runtime_release_slots where state='active')=1
  and not exists(select 1 from control.fleet_activation_intents where fleet_run_id=fleet.id)
  and not exists(select 1 from control.pending_fleet_release_recoveries where driver_operation_id=driver.id)
  and (select count(*) from control.tenant_release_adoptions where operation_id=upstream.id)
   =jsonb_array_length(fleet.tenant_snapshot)
  and not exists(select 1 from jsonb_array_elements(fleet.tenant_snapshot) item
   where not exists(select 1 from control.tenant_release_adoptions adoption
    join control.odoo_databases database on database.id=adoption.database_id
    where adoption.operation_id=upstream.id and adoption.release_id=fleet.release_id
     and adoption.workshop_id=(item->>'workshop_id')::uuid
     and adoption.database_id=(item->>'database_id')::uuid
     and database.database_ref=item->>'database_ref' and database.workshop_id=adoption.workshop_id
     and database.state='ready' and database.deleted_at is null
     and adoption.state='pending' and adoption.version=1 and adoption.evidence='{}'::jsonb
     and adoption.started_at is null and adoption.verified_at is null
     and adoption.activated_at is null and adoption.failure_class is null
     and not exists(select 1 from control.workshop_recovery_points point
       where point.id=adoption.backup_recovery_id
        and (point.state<>'queued' or point.storage_ref is not null or point.ready_at is not null
          or point.verification_state<>'pending' or point.verified_at is not null))))
  and (select count(*) from control.workshop_route_projection_state)=(select count(*) from control.workshops)
  and (select count(*) from control.workshop_route_application_leases)=(select count(*) from control.workshops)
  and not exists(select 1 from control.workshop_route_projection_state head
   join control.workshop_route_application_leases route on route.workshop_id=head.workshop_id
   where route.state<>'idle' or route.initialization_required
    or head.applied_generation is null or head.applied_disposition<>'present'
    or head.applied_rendered_digest is null or head.applied_fence_token is null
    or head.desired_generation is distinct from head.applied_generation
    or head.desired_digest is distinct from head.applied_digest
    or head.desired_disposition is distinct from head.applied_disposition)
$function$;

create function control.reacquire_pending_fleet_release(
 p_control_operation_id uuid,p_control_operation_attempt integer,p_control_operation_owner text,
 p_fleet_run_id uuid,p_idempotency_key text,p_request_digest text,
 p_instance_owner uuid,p_execution_token uuid,p_resource_lease_token uuid,p_ttl_seconds integer,
 p_expected jsonb,p_observed_runtime jsonb
) returns table(outcome text,driver_operation_id uuid,fence_token bigint,reserved_workshops uuid[])
 language plpgsql security definer set search_path=pg_catalog,control as $function$
declare v_current jsonb; v_driver uuid; v_fence bigint; v_now timestamptz; v_reserved uuid[]; v_count integer;
begin
 if p_instance_owner is null or p_execution_token is null or p_resource_lease_token is null
  or p_ttl_seconds is null or p_ttl_seconds not between 60 and 1200
  or p_expected is null or jsonb_typeof(p_expected)<>'object'
  or p_observed_runtime is null or jsonb_typeof(p_observed_runtime)<>'object'
  or (p_observed_runtime->>'runtime_container_id' ~ '^[0-9a-f]{64}$') is not true
  or jsonb_typeof(p_observed_runtime->'prior_loaded_identity') is distinct from 'object'
  or (p_observed_runtime->>'prior_directory_device' ~ '^[1-9][0-9]*$') is not true
  or (p_observed_runtime->>'prior_directory_inode' ~ '^[1-9][0-9]*$') is not true
  or control.valid_route_set_prior_selector_identity(p_observed_runtime->>'prior_selector',p_observed_runtime->'prior_loaded_identity') is not true
  or p_observed_runtime->>'prior_selector'='generations/boot-live' then
  return query select 'not_reconcilable',null::uuid,null::bigint,null::uuid[]; return;
 end if;
 perform 1 from control.operations where id=p_control_operation_id for update;
 perform 1 from control.deployment_driver_resource_leases where resource_key='runtime/shared-odoo' for update;
 perform 1 from control.release_fleet_runs where id=p_fleet_run_id for update;
 begin
  lock table control.tenant_release_adoptions,control.odoo_databases,
   control.runtime_release_slots,control.workshop_route_projection_state,
   control.workshop_route_application_leases,control.workshop_recovery_points,
   control.fleet_activation_intents,control.workshops in share mode nowait;
 exception when lock_not_available then
  return query select 'not_reconcilable',null::uuid,null::bigint,null::uuid[]; return;
 end;
 v_current:=control.read_pending_fleet_release_recovery(p_control_operation_id,p_control_operation_attempt,
  p_control_operation_owner,p_fleet_run_id,p_idempotency_key,p_request_digest);
 if v_current is null or v_current is distinct from p_expected then
  return query select 'not_reconcilable',null::uuid,null::bigint,null::uuid[]; return;
 end if;
 v_driver:=(v_current->>'driver_operation_id')::uuid;
 v_fence:=(v_current->>'fence_token')::bigint;
 v_now:=clock_timestamp();
 select array_agg((item->>'workshop_id')::uuid order by (item->>'workshop_id')::uuid)
 into v_reserved from jsonb_array_elements(v_current->'tenant_snapshot') item;
    if cardinality(v_reserved) not between 1 and 500
       or exists(
            select 1
            from jsonb_array_elements((select tenant_snapshot
                    from control.release_fleet_runs where id=p_fleet_run_id)) item
            left join control.workshop_route_projection_state state
              on state.workshop_id=(item->>'workshop_id')::uuid
            left join control.workshop_route_application_leases lease
              on lease.workshop_id=state.workshop_id
            left join control.workshop_route_projections projection
              on projection.workshop_id=state.workshop_id
             and projection.generation=state.applied_generation
             and projection.projection_digest=state.applied_digest
             and projection.disposition=state.applied_disposition
            where state.workshop_id is null or lease.workshop_id is null
               or lease.state<>'idle' or lease.initialization_required
               or state.desired_generation is distinct from state.applied_generation
               or state.desired_digest is distinct from state.applied_digest
               or state.desired_disposition is distinct from state.applied_disposition
               or state.applied_generation is null
               or state.applied_disposition is distinct from 'present'
               or state.applied_rendered_digest is null
               or state.applied_fence_token is null
               or projection.workshop_id is null
               or projection.projection is null
               or jsonb_typeof(projection.projection)<>'object'
               or (select count(*) from jsonb_object_keys(projection.projection))<>6
               or not (projection.projection ?& array[
                    'database_id','database_ref','public_hostname','paperless_mode',
                    'paperless_hostname','custom_hostnames'])
               or projection.projection->>'database_id' is distinct from item->>'database_id'
               or projection.projection->>'database_ref' is distinct from item->>'database_ref'
               or ((projection.projection->>'paperless_mode')<>'absent') is distinct from
                    ((item->>'paperless_enabled')::boolean)
               or jsonb_typeof(projection.projection->'custom_hostnames')<>'array'
               or exists(
                    select 1 from (
                        select value->>'hostname' hostname,
                               lag(value->>'hostname') over(order by ordinality) prior,
                               value,ordinality
                        from jsonb_array_elements(projection.projection->'custom_hostnames')
                             with ordinality
                    ) custom
                    where jsonb_typeof(custom.value)<>'object'
                       or (select count(*) from jsonb_object_keys(custom.value))<>2
                       or not (custom.value ?& array['hostname','canonical'])
                       or jsonb_typeof(custom.value->'hostname')<>'string'
                       or jsonb_typeof(custom.value->'canonical')<>'boolean'
                       or custom.prior>=custom.hostname
               )
       ) then
        raise exception 'release route snapshot is incomplete, drifted, or noncanonical'
            using errcode='55000';
    end if;


 insert into control.pending_fleet_release_recoveries(driver_operation_id,fleet_run_id,
  control_operation_id,original_fence_token,reacquired_fence_token,evidence,observed_runtime,recovered_by)
 values(v_driver,p_fleet_run_id,p_control_operation_id,v_fence,v_fence+1,v_current,p_observed_runtime,p_instance_owner);
 update control.deployment_driver_operations set control_operation_attempt=p_control_operation_attempt,
  control_operation_lease_owner=p_control_operation_owner,execution_token=p_execution_token,
  lease_expires_at=v_now+make_interval(secs=>p_ttl_seconds),execution_attempt=execution_attempt+1,
  safe_error=null,updated_at=v_now where id=v_driver;
 update control.deployment_driver_resource_leases set state='held',fence_token=v_fence+1,
  lease_owner=p_instance_owner,lease_token=p_resource_lease_token,
  lease_expires_at=v_now+make_interval(secs=>p_ttl_seconds),heartbeat_at=v_now,
  quarantined_at=null,safe_error=null,updated_at=v_now where resource_key='runtime/shared-odoo';
 update control.release_fleet_runs set driver_fence_token=v_fence+1,updated_at=v_now where id=p_fleet_run_id;
 update control.deployment_driver_operations set release_route_snapshot_protocol_version=2 where id=v_driver;

    insert into control.fleet_release_route_snapshots(
        driver_operation_id,fleet_run_id,protocol_version,
        original_global_fence_token,snapshot_count
    ) values(v_driver,p_fleet_run_id,2,v_fence+1,
        cardinality(v_reserved));

    insert into control.fleet_release_route_snapshot_items(
        driver_operation_id,fleet_run_id,workshop_id,database_id,database_ref,
        paperless_enabled,generation,projection_digest,disposition,
        canonical_projection,applied_rendered_digest,applied_fence_token,
        route_fence_token
    )
    select v_driver,p_fleet_run_id,
        (item->>'workshop_id')::uuid,(item->>'database_id')::uuid,
        item->>'database_ref',(item->>'paperless_enabled')::boolean,
        state.applied_generation,state.applied_digest,state.applied_disposition,
        projection.projection,state.applied_rendered_digest,state.applied_fence_token,
        lease.fence_token
    from jsonb_array_elements((select tenant_snapshot
            from control.release_fleet_runs where id=p_fleet_run_id)) item
    join control.workshop_route_projection_state state
      on state.workshop_id=(item->>'workshop_id')::uuid
    join control.workshop_route_application_leases lease
      on lease.workshop_id=state.workshop_id
    join control.workshop_route_projections projection
      on projection.workshop_id=state.workshop_id
     and projection.generation=state.applied_generation
     and projection.projection_digest=state.applied_digest
     and projection.disposition=state.applied_disposition
    order by state.workshop_id;
    get diagnostics v_count=row_count;
    if v_count<>cardinality(v_reserved) then
        raise exception 'release route snapshot cardinality drifted' using errcode='40001';
    end if;

 return query select 'acquired',v_driver,v_fence+1,v_reserved;
end $function$;
revoke all on table control.pending_fleet_release_recoveries from public;
revoke all on function control.read_pending_fleet_release_recovery(uuid,integer,text,uuid,text,text) from public;
revoke all on function control.reacquire_pending_fleet_release(uuid,integer,text,uuid,text,text,uuid,uuid,uuid,integer,jsonb,jsonb) from public;
do $migration$ begin
 if exists(select 1 from pg_roles where rolname='control_driver_ledger') then
  grant execute on function control.read_pending_fleet_release_recovery(uuid,integer,text,uuid,text,text),
   control.reacquire_pending_fleet_release(uuid,integer,text,uuid,text,text,uuid,uuid,uuid,integer,jsonb,jsonb)
   to control_driver_ledger;
 end if;
end $migration$;

create or replace function control.validate_release_route_snapshot_protocol_update()
returns trigger language plpgsql
set search_path=pg_catalog, control
as $function$
begin
    if old.release_route_snapshot_protocol_version is not null
       and new.release_route_snapshot_protocol_version is distinct from
            old.release_route_snapshot_protocol_version then
        raise exception 'release route snapshot protocol identity is immutable'
            using errcode='55000';
    end if;
    if old.release_route_snapshot_protocol_version is null
       and new.release_route_snapshot_protocol_version is not null
       and not (old.action='release' and old.state='in_progress'
           and old.safe_error is null and (old.execution_attempt=1 or (old.execution_attempt=2
             and exists(select 1 from control.pending_fleet_release_recoveries recovery
               join control.deployment_driver_resource_leases resource on resource.resource_key='runtime/shared-odoo'
               where recovery.driver_operation_id=old.id and resource.driver_operation_id=old.id
                and resource.fence_token=recovery.reacquired_fence_token
                and recovery.original_fence_token+1=recovery.reacquired_fence_token)))
           and old.execution_token is not null and old.lease_expires_at>now()
           and old.release_executor_protocol_version=1
           and exists(select 1 from control.deployment_driver_resource_leases lease
               where lease.resource_key='runtime/shared-odoo'
                 and lease.state='held' and lease.authority_kind='release'
                 and lease.driver_operation_id=old.id
                 and lease.lease_expires_at>now())) then
        raise exception 'release route snapshot protocol must be bound at fresh admission'
            using errcode='55000';
    end if;
    return new;
end
$function$;
