-- A preparation is a permanent write-ahead boundary for shared runtime effects.
-- Deploy this together with the driver admission lock protocol: upstream operation,
-- global resource, then preparation. Old driver processes must stop before rollout.
alter table control.deployment_driver_operations
 add column release_effects_started_at timestamptz;

create function control.preserve_release_effects_marker() returns trigger
language plpgsql set search_path=pg_catalog,control as $$
begin
 if old.release_effects_started_at is not null and
    new.release_effects_started_at is distinct from old.release_effects_started_at then
  raise exception 'release effects marker is permanent' using errcode='23514';
 end if;
 return new;
end $$;
create trigger preserve_release_effects_marker before update
 on control.deployment_driver_operations for each row
 execute function control.preserve_release_effects_marker();

create table control.initial_release_no_effect_recoveries (
 driver_operation_id uuid primary key references control.deployment_driver_operations(id),
 control_operation_id uuid not null references control.operations(id),
 idempotency_key text not null,
 target_key text not null,
 request_digest text not null,
 original_fence_token bigint not null check(original_fence_token>0),
 reacquired_fence_token bigint not null check(reacquired_fence_token=original_fence_token+1),
 original_execution_attempt integer not null check(original_execution_attempt=1),
 decision text not null default 'not_applied' check(decision='not_applied'),
 recovered_by uuid not null,
 created_at timestamptz not null default clock_timestamp()
);
create function control.preserve_initial_no_effect_receipt() returns trigger
language plpgsql set search_path=pg_catalog,control as $$
begin
 raise exception 'initial release recovery receipt is immutable' using errcode='23514';
end $$;
create trigger preserve_initial_no_effect_receipt before update or delete
 on control.initial_release_no_effect_recoveries for each row
 execute function control.preserve_initial_no_effect_receipt();
revoke all on control.initial_release_no_effect_recoveries from public;

create function control.reacquire_unprepared_initial_release(
 p_control_operation_id uuid,
 p_control_operation_attempt integer,
 p_control_operation_owner text,
 p_idempotency_key text,
 p_target_key text,
 p_request_digest text,
 p_instance_owner uuid,
 p_execution_token uuid,
 p_resource_lease_token uuid,
 p_ttl_seconds integer
) returns table(outcome text,driver_operation_id uuid,fence_token bigint)
language plpgsql security definer set search_path=pg_catalog,control as $$
declare
 v_resource control.deployment_driver_resource_leases%rowtype;
 v_operation control.deployment_driver_operations%rowtype;
 v_release_id text;
 v_now timestamptz;
begin
 if p_control_operation_id is null or p_control_operation_attempt is null
 or p_control_operation_attempt<=0 or p_control_operation_owner is null
 or btrim(p_control_operation_owner)='' or p_idempotency_key is null
 or btrim(p_idempotency_key)='' or length(p_idempotency_key)>180
 or p_target_key is null or p_target_key !~ '^initial/[A-Za-z0-9._:-]{1,200}$'
 or p_request_digest is null or p_request_digest !~ '^[0-9a-f]{64}$'
 or p_instance_owner is null or p_execution_token is null
 or p_resource_lease_token is null or p_ttl_seconds is null
 or p_ttl_seconds<60 or p_ttl_seconds>1200 then
  return query select 'invalid'::text,null::uuid,null::bigint; return;
 end if;
 -- Lock before checking the lease: a waiting caller must use current authority.
 perform 1 from control.operations where id=p_control_operation_id for update;
 if not exists(select 1 from control.operations op where op.id=p_control_operation_id
 and op.kind='odoo.release.adopt' and op.queue='release-adoption'
 and op.workshop_id is null and op.state='in_flight'
 and op.attempt=p_control_operation_attempt and op.leased_by=p_control_operation_owner
 and op.lease_expires_at>clock_timestamp() and op.payload->>'phase'='preflight'
 and p_target_key='initial/'||(op.payload->>'release_id')) then
  return query select 'upstream_lease_lost'::text,null::uuid,null::bigint; return;
 end if;
 select * into v_resource from control.deployment_driver_resource_leases
 where resource_key='runtime/shared-odoo' for update;
 if not found or v_resource.state is distinct from 'quarantined'
 or v_resource.authority_kind is distinct from 'release'
 or v_resource.driver_operation_id is null or v_resource.fence_token<=0
 or v_resource.effect_run_id is not null
 or v_resource.route_set_publication_id is not null then
  return query select 'not_reconcilable'::text,null::uuid,null::bigint; return;
 end if;
 select * into v_operation from control.deployment_driver_operations
 where id=v_resource.driver_operation_id for update;
 if not found or v_operation.action is distinct from 'release'
 or v_operation.state is distinct from 'in_progress'
 or v_operation.safe_error is distinct from 'runtime_outcome_unknown'
 or v_operation.control_operation_id is distinct from p_control_operation_id
 or v_operation.idempotency_key is distinct from p_idempotency_key
 or v_operation.target_key is distinct from p_target_key
 or v_operation.request_digest is distinct from p_request_digest
 or v_operation.execution_attempt is distinct from 1
 or v_operation.lease_expires_at>clock_timestamp() then
  return query select 'not_reconcilable'::text,null::uuid,null::bigint; return;
 end if;
 -- Predicate locks prevent concurrent first-fleet writes or history deletion.
 -- NOWAIT fails closed instead of reversing another workflow's row-lock order.
 begin
  lock table control.application_releases,
   control.deployment_driver_operations,control.extension_volume_preparations,
   control.initial_release_no_effect_recoveries,control.odoo_databases,
   control.release_driver_reconciliations,control.release_fleet_runs,
   control.runtime_release_slots,control.tenant_release_adoptions,
   control.workshop_route_application_leases,control.workshops in share mode nowait;
 exception when lock_not_available then
  return query select 'not_reconcilable'::text,null::uuid,null::bigint; return;
 end;
 v_release_id:=substr(p_target_key,9);
 -- The legacy first attempt has no marker. Reject all possible historical or
 -- current effects, including preparation rows undergoing garbage collection.
 if v_operation.release_effects_started_at is not null
 or exists(select 1 from control.deployment_driver_operations d where d.action='release' and d.id<>v_operation.id)
 or exists(select 1 from control.extension_volume_preparations)
 or exists(select 1 from control.runtime_release_slots)
 or exists(select 1 from control.workshops)
 or exists(select 1 from control.odoo_databases)
 or exists(select 1 from control.tenant_release_adoptions)
 or exists(select 1 from control.release_fleet_runs)
 or exists(select 1 from control.workshop_route_application_leases)
 or exists(select 1 from control.application_releases where status='active')
 or exists(select 1 from control.release_driver_reconciliations r where r.driver_operation_id=v_operation.id)
 or exists(select 1 from control.initial_release_no_effect_recoveries r where r.driver_operation_id=v_operation.id)
 or not exists(select 1 from control.application_releases where id=v_release_id and status='preflighting') then
  return query select 'effects_present'::text,null::uuid,null::bigint; return;
 end if;
 -- Recheck expiry after all blocking locks; never mint authority for an expired worker.
 v_now:=clock_timestamp();
 if not exists(select 1 from control.operations op where op.id=p_control_operation_id and op.lease_expires_at>v_now) then
  return query select 'upstream_lease_lost'::text,null::uuid,null::bigint; return;
 end if;
 insert into control.initial_release_no_effect_recoveries(
 driver_operation_id,control_operation_id,idempotency_key,target_key,request_digest,
 original_fence_token,reacquired_fence_token,original_execution_attempt,recovered_by)
 values(v_operation.id,p_control_operation_id,p_idempotency_key,p_target_key,p_request_digest,
 v_resource.fence_token,v_resource.fence_token+1,1,p_instance_owner);
 update control.deployment_driver_operations set
 control_operation_attempt=p_control_operation_attempt,
 control_operation_lease_owner=p_control_operation_owner,
 execution_token=p_execution_token,lease_expires_at=v_now+make_interval(secs=>p_ttl_seconds),
 execution_attempt=execution_attempt+1,safe_error=null,updated_at=v_now
 where id=v_operation.id;
 update control.deployment_driver_resource_leases set state='held',
 fence_token=v_resource.fence_token+1,lease_owner=p_instance_owner,
 lease_token=p_resource_lease_token,lease_expires_at=v_now+make_interval(secs=>p_ttl_seconds),
 heartbeat_at=v_now,quarantined_at=null,safe_error=null,updated_at=v_now
 where resource_key='runtime/shared-odoo';
 return query select 'acquired'::text,v_operation.id,v_resource.fence_token+1;
end $$;
revoke all on function control.reacquire_unprepared_initial_release(uuid,integer,text,text,text,text,uuid,uuid,uuid,integer) from public;
do $$ begin
 if exists(select 1 from pg_roles where rolname='control_driver_ledger') then
  grant execute on function control.reacquire_unprepared_initial_release(uuid,integer,text,text,text,text,uuid,uuid,uuid,integer) to control_driver_ledger;
 end if;
end $$;

-- Hold the same admission locks as recovery without exposing lease-table DML.
create function control.lock_release_preparation_authority(
 p_driver_operation_id uuid,p_control_operation_id uuid,
 p_control_operation_attempt integer,p_control_operation_owner text,
 p_instance_owner uuid,p_execution_token uuid,p_resource_lease_token uuid,
 p_fence_token bigint
) returns boolean language plpgsql security definer
set search_path=pg_catalog,control as $$
begin
 perform 1 from control.operations where id=p_control_operation_id for update;
 perform 1 from control.deployment_driver_resource_leases
 where resource_key='runtime/shared-odoo' for update;
 return exists(
 select 1 from control.deployment_driver_operations driver
 join control.operations op on op.id=driver.control_operation_id
 join control.deployment_driver_resource_leases resource
 on resource.resource_key='runtime/shared-odoo' and resource.driver_operation_id=driver.id
 where driver.id=p_driver_operation_id and driver.action='release'
 and driver.control_operation_id=p_control_operation_id
 and driver.control_operation_attempt=p_control_operation_attempt
 and driver.control_operation_lease_owner=p_control_operation_owner
 and driver.execution_token=p_execution_token and driver.state='in_progress'
 and driver.lease_expires_at>clock_timestamp()
 and op.state='in_flight' and op.attempt=p_control_operation_attempt
 and op.leased_by=p_control_operation_owner and op.lease_expires_at>clock_timestamp()
 and op.kind='odoo.release.adopt' and op.queue='release-adoption' and op.workshop_id is null
 and resource.state='held' and resource.authority_kind='release'
 and resource.lease_owner=p_instance_owner and resource.lease_token=p_resource_lease_token
 and resource.fence_token=p_fence_token and resource.lease_expires_at>clock_timestamp());
end $$;
revoke all on function control.lock_release_preparation_authority(uuid,uuid,integer,text,uuid,uuid,uuid,bigint) from public;
do $$ begin
 if exists(select 1 from pg_roles where rolname='control_driver_ledger') then
  grant execute on function control.lock_release_preparation_authority(uuid,uuid,integer,text,uuid,uuid,uuid,bigint) to control_driver_ledger;
 end if;
end $$;

create function control.mark_release_preparation_effects_started(
 p_driver_operation_id uuid,p_control_operation_id uuid,
 p_control_operation_attempt integer,p_control_operation_owner text,
 p_instance_owner uuid,p_execution_token uuid,p_resource_lease_token uuid,
 p_fence_token bigint,p_volume_name text
) returns boolean language plpgsql security definer
set search_path=pg_catalog,control as $$
begin
 if not control.lock_release_preparation_authority(
 p_driver_operation_id,p_control_operation_id,p_control_operation_attempt,
 p_control_operation_owner,p_instance_owner,p_execution_token,
 p_resource_lease_token,p_fence_token) then return false; end if;
 if not exists(select 1 from control.extension_volume_preparations
 where volume_name=p_volume_name and lease_id=p_execution_token
 and lease_expires_at>clock_timestamp()) then return false; end if;
 update control.deployment_driver_operations
 set release_effects_started_at=coalesce(release_effects_started_at,clock_timestamp())
 where id=p_driver_operation_id and execution_token=p_execution_token
 and state='in_progress' and lease_expires_at>clock_timestamp();
 return found;
end $$;
revoke all on function control.mark_release_preparation_effects_started(uuid,uuid,integer,text,uuid,uuid,uuid,bigint,text) from public;
do $$ begin
 if exists(select 1 from pg_roles where rolname='control_driver_ledger') then
  grant execute on function control.mark_release_preparation_effects_started(uuid,uuid,integer,text,uuid,uuid,uuid,bigint,text) to control_driver_ledger;
 end if;
end $$;
