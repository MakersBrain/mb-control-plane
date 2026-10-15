-- Forward recovery is restricted to the first bootstrap attempt, optionally resumed by0064.
-- The caller must hold SharedOdooHostGuard continuously from exact never-started Created
-- candidate observation through admission and completion. SQL revalidates all
-- durable identity, history and lease predicates; this receipt is not readiness.
create table control.initial_release_forward_recoveries (
 driver_operation_id uuid primary key references control.deployment_driver_operations(id),
 control_operation_id uuid not null references control.operations(id),
 idempotency_key text not null,target_key text not null,request_digest text not null,
 manifest_digest text not null,volume_name text not null,observation jsonb not null,
 original_fence_token bigint not null check(original_fence_token>0),
 reacquired_fence_token bigint not null check(reacquired_fence_token=original_fence_token+1),
 original_execution_attempt integer not null check(original_execution_attempt in (1,2)),
 decision text not null default 'resume_preparation' check(decision='resume_preparation'),
 recovered_by uuid not null,created_at timestamptz not null default clock_timestamp()
);
create trigger preserve_initial_forward_receipt before update or delete
 on control.initial_release_forward_recoveries for each row
 execute function control.preserve_initial_no_effect_receipt();
revoke all on control.initial_release_forward_recoveries from public;

create function control.reacquire_prepared_initial_release(
 p_control_operation_id uuid,
 p_control_operation_attempt integer,
 p_control_operation_owner text,
 p_idempotency_key text,
 p_target_key text,
 p_request_digest text,
 p_instance_owner uuid,
 p_execution_token uuid,
 p_resource_lease_token uuid,
 p_ttl_seconds integer,
 p_expected_driver_operation_id uuid,p_expected_fence bigint,
 p_manifest_digest text,p_volume_name text,p_observation jsonb
) returns table(outcome text,driver_operation_id uuid,fence_token bigint)
language plpgsql security definer set search_path=pg_catalog,control as $$
declare
 v_resource control.deployment_driver_resource_leases%rowtype;
 v_operation control.deployment_driver_operations%rowtype;
 v_release_id text;
 v_now timestamptz;
 v_observation_keys text[];
begin
 if jsonb_typeof(p_observation) is distinct from 'object' then
  return query select 'invalid'::text,null::uuid,null::bigint; return;
 end if;
 select array_agg(key order by key) into v_observation_keys from jsonb_object_keys(p_observation) key;
 if v_observation_keys is distinct from array['extension_manifest_digest','payload_digest','runtime_config_digest','runtime_container_id','runtime_container_name','runtime_image_config_digest','runtime_image_ref','runtime_role','slot']::text[]
 or exists(select 1 from jsonb_each(p_observation) e where jsonb_typeof(e.value)<>'string')
 or p_observation->>'runtime_container_id' !~ '^[0-9a-f]{64}$'
 or p_observation->>'runtime_container_name' !~ '^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$'
 or p_observation->>'runtime_role' !~ '^[a-z_][a-z0-9_]{0,62}$'
 or p_observation->>'slot' not in ('blue','green')
 or p_observation->>'runtime_image_ref' !~ '^.{1,240}@sha256:[0-9a-f]{64}$'
 or p_observation->>'runtime_image_config_digest' !~ '^sha256:[0-9a-f]{64}$'
 or p_observation->>'runtime_config_digest' !~ '^sha256:[0-9a-f]{64}$'
 or p_observation->>'extension_manifest_digest' !~ '^sha256:[0-9a-f]{64}$'
 or p_observation->>'payload_digest' !~ '^sha256:[0-9a-f]{64}$'
 or p_expected_driver_operation_id is null or p_expected_fence is null or p_expected_fence<=0
 or p_manifest_digest is null or p_manifest_digest !~ '^sha256:[0-9a-f]{64}$'
 or p_volume_name is null or p_volume_name !~ '^mb-(control-|dev[1-4]-)?ext-[a-f0-9]{16}-[a-f0-9]{16}$' then
  return query select 'invalid'::text,null::uuid,null::bigint; return;
 end if;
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
 or v_resource.driver_operation_id is distinct from p_expected_driver_operation_id
 or v_resource.fence_token is distinct from p_expected_fence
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
 or coalesce(v_operation.execution_attempt,0) not in (1,2)
 or v_operation.lease_expires_at>clock_timestamp() then
  return query select 'not_reconcilable'::text,null::uuid,null::bigint; return;
 end if;
 -- Predicate locks prevent concurrent first-fleet writes or history deletion.
 -- NOWAIT fails closed instead of reversing another workflow's row-lock order.
 begin
  lock table control.application_releases,
   control.deployment_driver_operations,control.extension_volume_preparations,
   control.initial_release_forward_recoveries,control.initial_release_no_effect_recoveries,control.odoo_databases,
   control.release_driver_reconciliations,control.release_fleet_runs,
   control.runtime_release_slots,control.tenant_release_adoptions,
   control.workshop_route_application_leases,control.workshops in share mode nowait;
 exception when lock_not_available then
  return query select 'not_reconcilable'::text,null::uuid,null::bigint; return;
 end;
 v_release_id:=substr(p_target_key,9);
 -- Forward recovery never claims absence of effects. A verified immutable
 -- preparation and an exact never-started Created candidate were observed under the host guard.
 if v_operation.release_effects_started_at is null
 or (v_operation.execution_attempt=2 and not exists(select 1 from control.initial_release_no_effect_recoveries r
  where r.driver_operation_id=v_operation.id and r.control_operation_id=p_control_operation_id
  and r.reacquired_fence_token=v_resource.fence_token and r.request_digest=p_request_digest))
 or (v_operation.execution_attempt=1 and exists(select 1 from control.initial_release_no_effect_recoveries r where r.driver_operation_id=v_operation.id))
 or exists(select 1 from control.initial_release_forward_recoveries r where r.driver_operation_id=v_operation.id)
 or exists(select 1 from control.deployment_driver_operations d where d.action='release' and d.id<>v_operation.id)
 or (select count(*) from control.extension_volume_preparations)<>1
 or not exists(select 1 from control.extension_volume_preparations p
  where p.volume_name=p_volume_name and p.release_id=v_release_id and p.verified_at is not null
  and p.extension_manifest_digest=p_observation->>'extension_manifest_digest'
  and p.payload_digest=p_observation->>'payload_digest')
 or exists(select 1 from control.runtime_release_slots)
 or exists(select 1 from control.workshops)
 or exists(select 1 from control.odoo_databases)
 or exists(select 1 from control.tenant_release_adoptions)
 or exists(select 1 from control.release_fleet_runs)
 or exists(select 1 from control.workshop_route_application_leases)
 or exists(select 1 from control.application_releases where status='active')
 or exists(select 1 from control.release_driver_reconciliations r where r.driver_operation_id=v_operation.id)
 or not exists(select 1 from control.application_releases
  where id=v_release_id and status='preflighting' and manifest_digest=p_manifest_digest
  and p_observation->>'runtime_role'='mb_runtime_'||substr(manifest->'odoo_runtime'->>'subject_digest',8,16)
  and exists(select 1 from jsonb_array_elements(manifest->'odoo_runtime'->'platforms') runtime
   where runtime->'platform'->>'os'='linux' and runtime->'platform'->>'architecture'='amd64'
   and runtime->>'config_digest'=p_observation->>'runtime_image_config_digest'
   and split_part(manifest->'odoo_runtime'->>'deployment_ref','@',1)||'@'||(runtime->>'manifest_digest')=p_observation->>'runtime_image_ref')
  and exists(select 1 from jsonb_array_elements(manifest->'extension_bundle'->'platforms') extension
   where extension->'platform'->>'os'='linux' and extension->'platform'->>'architecture'='amd64'
   and extension->>'manifest_digest'=p_observation->>'extension_manifest_digest'
   and extension->>'payload_digest'=p_observation->>'payload_digest')) then
  return query select 'effects_present'::text,null::uuid,null::bigint; return;
 end if;
 -- Recheck expiry after all blocking locks; never mint authority for an expired worker.
 v_now:=clock_timestamp();
 if not exists(select 1 from control.operations op where op.id=p_control_operation_id and op.lease_expires_at>v_now) then
  return query select 'upstream_lease_lost'::text,null::uuid,null::bigint; return;
 end if;
 insert into control.initial_release_forward_recoveries(
 driver_operation_id,control_operation_id,idempotency_key,target_key,request_digest,
 manifest_digest,volume_name,observation,original_fence_token,reacquired_fence_token,
 original_execution_attempt,recovered_by)
 values(v_operation.id,p_control_operation_id,p_idempotency_key,p_target_key,p_request_digest,
 p_manifest_digest,p_volume_name,p_observation,v_resource.fence_token,v_resource.fence_token+1,v_operation.execution_attempt,p_instance_owner);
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
revoke all on function control.reacquire_prepared_initial_release(uuid,integer,text,text,text,text,uuid,uuid,uuid,integer,uuid,bigint,text,text,jsonb) from public;
do $$ begin
 if exists(select 1 from pg_roles where rolname='control_driver_ledger') then
  grant execute on function control.reacquire_prepared_initial_release(uuid,integer,text,text,text,text,uuid,uuid,uuid,integer,uuid,bigint,text,text,jsonb) to control_driver_ledger;
 end if;
end $$;

