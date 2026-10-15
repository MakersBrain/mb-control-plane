-- Full verified backup restoration is distinct from backup-free pre-upgrade abort.
-- It retains class-C release evidence and requires every snapshot actually restored.
create table control.release_verified_restore_certificates(
 driver_operation_id uuid primary key references control.deployment_driver_operations(id),
 context jsonb not null, certified_at timestamptz not null default clock_timestamp());
create trigger release_verified_restore_certificates_immutable before update or delete on control.release_verified_restore_certificates for each row execute function control.reject_audit_mutation();
create table control.release_verified_restore_tenant_receipts(
 driver_operation_id uuid not null references control.release_verified_restore_certificates(driver_operation_id),
 claim_fence bigint not null,workshop_id uuid not null,receipt jsonb not null,
 restored_at timestamptz not null default clock_timestamp(),primary key(driver_operation_id,claim_fence,workshop_id));
create trigger release_verified_restore_tenant_receipts_immutable before update or delete on control.release_verified_restore_tenant_receipts for each row execute function control.reject_audit_mutation();
create table control.release_verified_restore_runtime_observations(
 driver_operation_id uuid not null references control.release_verified_restore_certificates(driver_operation_id),
 claim_fence bigint not null,observation jsonb not null,observed_at timestamptz not null default clock_timestamp(),primary key(driver_operation_id,claim_fence));
create trigger release_verified_restore_runtime_observations_immutable before update or delete on control.release_verified_restore_runtime_observations for each row execute function control.reject_audit_mutation();
create function control.read_release_verified_restore_context(p_driver uuid) returns jsonb
language sql stable security definer set search_path=pg_catalog,control as $function$
select jsonb_build_object('driver_operation_id',p.driver_operation_id,'fleet_run_id',p.fleet_run_id,
 'release_change_class',candidate.change_class,'publication',to_jsonb(p),'runtime',jsonb_build_object('slot',r.slot,'image_ref',r.evidence->>'runtime_deployment_ref',
 'image_config_digest',r.odoo_config_digest,'config_digest',r.evidence->>'runtime_config_digest',
 'extension_volume',r.extension_volume,'prior_runtime_role','mb_runtime_'||substr(r.odoo_subject_digest,8,16),
 'failed_runtime_role','mb_runtime_'||substr(candidate.odoo_subject_digest,8,16)),
 'tenants',(select jsonb_agg(jsonb_build_object('workshop_id',a.workshop_id,'database_id',a.database_id,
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
   a.release_id<>fleet.release_id or a.state<>'failed' or a.version<>5
   or a.failure_class is distinct from 'release_preparation_rollback_failed'
   or a.source_release_id is distinct from r.release_id
   or a.evidence<>jsonb_build_object('old_runtime_access_revoked',true,'verified_recovery_point_id',a.backup_recovery_id)
   or a.started_at is null or a.verified_at is not null or a.activated_at is not null
   or d.id is null or d.deleted_at is not null or d.state<>'ready'
   or b.id is null or b.state<>'ready' or b.storage_ref is null or b.ready_at is null
   or b.verification_state<>'verified' or b.verified_at is null
   or b.kind<>'backup' or b.workshop_id<>a.workshop_id or b.database_id is distinct from a.database_id
   or b.source_release is distinct from a.source_release_id
   or (b.manifest_digest ~ '^[0-9a-f]{64}$') is not true
   or b.format_version is distinct from 'mb-workshop-recovery-v2'
   or b.component_scope is distinct from array['odoo']::text[]))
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
create function control.has_release_verified_restore_certificate(p_driver uuid) returns boolean
language sql stable security definer set search_path=pg_catalog,control as $function$
 select exists(select 1 from control.release_verified_restore_certificates
 where driver_operation_id=p_driver and context=control.read_release_verified_restore_context(p_driver))
$function$;
create function control.certify_release_verified_restore(p_operation uuid,p_attempt integer,p_owner text)
returns jsonb language plpgsql security definer set search_path=pg_catalog,control as $function$
declare v_driver uuid; v_context jsonb;
begin
 perform 1 from control.operations where id=p_operation and kind='odoo.release.adopt' and queue='release-adoption'
  and state='in_flight' and attempt=p_attempt and leased_by=p_owner and lease_expires_at>clock_timestamp() for update;
 if not found then return null; end if;
 select driver_operation_id into v_driver from control.deployment_driver_resource_leases
 where resource_key='runtime/shared-odoo' and state='quarantined' and authority_kind='release' for update;
 if not found then return null; end if;
 perform 1 from control.fleet_release_route_publications where driver_operation_id=v_driver
  and control_operation_id=p_operation and control_operation_attempt<p_attempt for update;
 if not found then return null; end if;
 lock table control.tenant_release_adoptions,control.workshop_recovery_points,control.runtime_release_slots in share mode;
 v_context:=control.read_release_verified_restore_context(v_driver);
 if v_context is null then return null; end if;
 insert into control.release_verified_restore_certificates(driver_operation_id,context) values(v_driver,v_context)
 on conflict(driver_operation_id) do nothing;
 if not control.has_release_verified_restore_certificate(v_driver) then return null; end if;
 return v_context;
end $function$;
create function control.lock_release_verified_restore_context(p_driver uuid,p_attempt integer,p_owner text,
 p_reconciler uuid,p_token uuid,p_fence bigint) returns jsonb
language plpgsql security definer set search_path=pg_catalog,control as $function$
begin
 if not control.lock_immutable_release_route_recovery_claim(p_driver,p_attempt,p_owner,p_reconciler,p_token,p_fence)
  or not control.has_release_verified_restore_certificate(p_driver) then return null; end if;
 return control.read_release_verified_restore_context(p_driver);
end $function$;
create function control.record_release_verified_restore_tenant(p_driver uuid,p_attempt integer,p_owner text,
 p_reconciler uuid,p_token uuid,p_fence bigint,p_workshop uuid,p_receipt jsonb) returns boolean
language plpgsql security definer set search_path=pg_catalog,control as $function$
declare v_context jsonb; v_tenant jsonb; v_existing jsonb;
begin
 v_context:=control.lock_release_verified_restore_context(p_driver,p_attempt,p_owner,p_reconciler,p_token,p_fence);
 if v_context is null then return false; end if;
 select item into v_tenant from jsonb_array_elements(v_context->'tenants') item where item->>'workshop_id'=p_workshop::text;
 if v_tenant is null or p_receipt is distinct from v_tenant||jsonb_build_object('snapshot_restored',true,'manifest_verified',true) then return false; end if;
 insert into control.release_verified_restore_tenant_receipts(driver_operation_id,claim_fence,workshop_id,receipt)
 values(p_driver,p_fence,p_workshop,p_receipt) on conflict do nothing;
 select receipt into v_existing from control.release_verified_restore_tenant_receipts where driver_operation_id=p_driver and claim_fence=p_fence and workshop_id=p_workshop;
 return v_existing=p_receipt;
end $function$;
create function control.record_release_verified_restore_runtime(p_driver uuid,p_attempt integer,p_owner text,
 p_reconciler uuid,p_token uuid,p_fence bigint,p_observation jsonb) returns boolean
language plpgsql security definer set search_path=pg_catalog,control as $function$
declare v_context jsonb; v_tenant jsonb; v_expected jsonb; v_existing jsonb;
begin
 v_context:=control.lock_release_verified_restore_context(p_driver,p_attempt,p_owner,p_reconciler,p_token,p_fence);
 if v_context is null then return false; end if;
 if (select count(*) from control.release_verified_restore_tenant_receipts where driver_operation_id=p_driver and claim_fence=p_fence)<>jsonb_array_length(v_context->'tenants') then return false; end if;
 select jsonb_agg(item->'workshop_id' order by item->>'workshop_id') into v_expected
 from jsonb_array_elements(v_context->'tenants') item;
 if jsonb_typeof(p_observation) is distinct from 'object'
  or p_observation-array['runtime_container_id','prior_slot','verified_workshops']<>'{}'::jsonb
  or (p_observation->>'runtime_container_id' ~ '^[0-9a-f]{64}$') is not true
  or p_observation->>'prior_slot' is distinct from v_context#>>'{runtime,slot}'
  or p_observation->'verified_workshops' is distinct from v_expected then return false; end if;
 for v_tenant in select * from jsonb_array_elements(v_context->'tenants') loop
  if not has_database_privilege(v_context#>>'{runtime,prior_runtime_role}',v_tenant->>'database_ref','CONNECT')
   or (v_context#>>'{runtime,failed_runtime_role}'<>v_context#>>'{runtime,prior_runtime_role}'
    and has_database_privilege(v_context#>>'{runtime,failed_runtime_role}',v_tenant->>'database_ref','CONNECT')) then return false; end if;
 end loop;
 insert into control.release_verified_restore_runtime_observations(driver_operation_id,claim_fence,observation)
 values(p_driver,p_fence,p_observation) on conflict do nothing;
 select observation into v_existing from control.release_verified_restore_runtime_observations
 where driver_operation_id=p_driver and claim_fence=p_fence;
 return v_existing=p_observation;
end $function$;
create or replace function control.claim_interrupted_immutable_release_route_publication(
 p_driver_operation_id uuid,p_control_operation_attempt integer,
 p_control_operation_lease_owner text,p_reconciliation_owner uuid,
 p_reconciliation_token uuid,p_ttl_seconds integer
) returns table(outcome text,claim_fence bigint,claim_mode text)
language plpgsql security definer set search_path=pg_catalog,control as $function$
declare v_publication control.fleet_release_route_publications%rowtype;
 v_claim control.fleet_release_route_publication_recovery_claims%rowtype;
 v_upstream control.operations%rowtype; v_global control.deployment_driver_resource_leases%rowtype;
 v_driver control.deployment_driver_operations%rowtype;
 v_expected integer; v_exact integer; v_mode text; v_expiry timestamptz; v_claim_found boolean;
begin
 if p_control_operation_attempt is null or p_control_operation_attempt<=0
  or p_control_operation_lease_owner is null or btrim(p_control_operation_lease_owner)=''
  or p_reconciliation_owner is null or p_reconciliation_token is null
  or p_ttl_seconds is null or p_ttl_seconds not between 60 and 1200 then
  return query select 'invalid',null::bigint,null::text; return;
 end if;
 select * into v_publication from control.fleet_release_route_publications
  where driver_operation_id=p_driver_operation_id;
 if not found then return query select 'not_found',null::bigint,null::text; return; end if;
 -- Canonical order: current upstream operation, protocol singleton, global, routes by UUID,
 -- driver, run/publication, then recovery ledger.
 select * into v_upstream from control.operations where id=v_publication.control_operation_id for update;
 perform 1 from control.route_set_publication_protocol_state where singleton for update;
 if not exists(select 1 from control.route_set_publication_protocol_state
   where singleton and protocol_version=1) then
  return query select 'protocol_incompatible',null::bigint,null::text; return;
 end if;
 select * into v_global from control.deployment_driver_resource_leases
  where resource_key='runtime/shared-odoo' for update;
 perform 1 from control.fleet_release_route_publication_owners owner
  join control.workshop_route_application_leases lease using(workshop_id)
  where owner.driver_operation_id=p_driver_operation_id order by owner.workshop_id for update of lease;
 select * into v_driver from control.deployment_driver_operations where id=p_driver_operation_id for update;
 perform 1 from control.release_fleet_runs where id=v_publication.fleet_run_id for update;
 select * into v_publication from control.fleet_release_route_publications
  where driver_operation_id=p_driver_operation_id for update;
 select * into v_claim from control.fleet_release_route_publication_recovery_claims
  where driver_operation_id=p_driver_operation_id order by claim_fence desc limit 1 for update;
 v_claim_found:=found;
 if exists(select 1 from control.fleet_release_route_publication_recovery_terminals
   where driver_operation_id=p_driver_operation_id) then
  return query select 'terminal',coalesce(v_claim.claim_fence,0),v_claim.claim_mode; return;
 end if;
 if v_upstream.id is null or v_upstream.kind<>'odoo.release.adopt'
  or v_upstream.queue<>'release-adoption' or v_upstream.workshop_id is not null
  or v_upstream.payload->>'phase' is distinct from 'adopt' or v_upstream.state<>'in_flight'
  or v_upstream.attempt<>p_control_operation_attempt
  or v_upstream.leased_by is distinct from p_control_operation_lease_owner
  or (v_upstream.lease_expires_at>clock_timestamp()) is not true
  or p_control_operation_attempt<=v_publication.control_operation_attempt then
  return query select 'authority_lost',null::bigint,null::text; return;
 end if;
 if v_claim_found and v_claim.claim_expires_at>now() then
  if v_claim.control_operation_attempt=p_control_operation_attempt
   and v_claim.control_operation_lease_owner=p_control_operation_lease_owner
   and v_claim.reconciliation_owner=p_reconciliation_owner
   and v_claim.reconciliation_token=p_reconciliation_token then
   return query select 'replay',v_claim.claim_fence,v_claim.claim_mode; return;
  end if;
  return query select 'busy',v_claim.claim_fence,v_claim.claim_mode; return;
 end if;
 select count(*) into v_expected from control.fleet_release_route_publication_owners
  where driver_operation_id=p_driver_operation_id;
 if v_publication.phase<>'quarantined' then
  -- A recovery claimant never steals a partially-live authority set.
  select count(*) into v_exact from control.fleet_release_route_publication_owners owner
   join control.workshop_route_application_leases lease using(workshop_id)
   where owner.driver_operation_id=p_driver_operation_id and lease.state='held'
    and lease.authority_kind='release-overlay' and lease.release_publication_id=p_driver_operation_id
    and lease.fence_token=owner.route_fence_token and lease.lease_expires_at<=now();
  if v_exact<>v_expected or v_global.state<>'held' or v_global.authority_kind<>'release'
   or v_global.driver_operation_id<>p_driver_operation_id
   or v_global.lease_owner<>v_publication.original_instance_owner
   or v_global.lease_token<>v_publication.original_global_lease_token
   or v_global.fence_token<>v_publication.original_global_fence_token
   or v_global.lease_expires_at>now()
   or v_driver.state<>'in_progress' or v_driver.execution_token<>v_publication.original_execution_token
   or v_driver.lease_expires_at is null or v_driver.lease_expires_at>now() then
   return query select 'not_expired',null::bigint,null::text; return;
  end if;
  if exists(select 1 from control.fleet_release_route_publication_owners owner
    join control.workshop_route_application_leases lease using(workshop_id)
    where owner.driver_operation_id=p_driver_operation_id and
     (lease.lease_owner is distinct from v_publication.original_instance_owner
      or lease.lease_token is distinct from v_publication.original_route_lease_token
      or lease.generation is distinct from owner.generation
      or lease.projection_digest is distinct from owner.projection_digest
      or lease.fence_token is distinct from owner.route_fence_token)) then
   return query select 'authority_inconsistent',null::bigint,null::text; return;
  end if;
  if not control.quarantine_immutable_release_route_publication(p_driver_operation_id,
    v_publication.original_instance_owner,v_publication.original_execution_token,
    v_publication.original_global_lease_token,v_publication.original_route_lease_token,
    v_publication.original_global_fence_token,'release_route_publication_outcome_unknown') then
   return query select 'authority_inconsistent',null::bigint,null::text; return;
  end if;
  select * into v_publication from control.fleet_release_route_publications
   where driver_operation_id=p_driver_operation_id;
  select * into v_global from control.deployment_driver_resource_leases
   where resource_key='runtime/shared-odoo';
  select * into v_driver from control.deployment_driver_operations where id=p_driver_operation_id;
 end if;
 select count(*) into v_exact from control.fleet_release_route_publication_owners owner
  join control.workshop_route_application_leases lease using(workshop_id)
  where owner.driver_operation_id=p_driver_operation_id and lease.state='quarantined'
   and lease.authority_kind='release-overlay' and lease.release_publication_id=p_driver_operation_id
   and lease.generation=owner.generation and lease.projection_digest=owner.projection_digest
   and lease.fence_token=owner.route_fence_token
   and lease.lease_owner=v_publication.original_instance_owner
   and lease.lease_token is null and lease.lease_expires_at is null
   and lease.quarantined_at is not null
   and lease.safe_error='release_route_publication_outcome_unknown';
 if v_exact<>v_expected or v_global.state<>'quarantined' or v_global.authority_kind<>'release'
  or v_global.driver_operation_id<>p_driver_operation_id
  or v_global.lease_owner<>v_publication.original_instance_owner
  or v_global.fence_token<>v_publication.original_global_fence_token
  or v_global.lease_token is not null or v_global.lease_expires_at is not null
  or v_global.quarantined_at is null
  or v_global.safe_error<>'runtime_outcome_unknown'
  or v_driver.state<>'in_progress' or v_driver.safe_error<>'runtime_outcome_unknown'
  or v_driver.execution_token is not null or v_driver.lease_expires_at is not null then
  return query select 'authority_inconsistent',null::bigint,null::text; return;
 end if;
 v_mode:=case when (control.has_release_preupgrade_abort_certificate(p_driver_operation_id) or control.has_release_verified_restore_certificate(p_driver_operation_id)) then 'restore_prior'
  when v_publication.external_effects_started_at is not null then 'forward_only'
  when v_publication.interrupted_phase in ('maintenance_publication_started','maintenance_observed') then 'restore_prior'
  else 'write_cleanup' end;
 v_expiry:=least(now()+make_interval(secs=>p_ttl_seconds),v_upstream.lease_expires_at);
 insert into control.fleet_release_route_publication_recovery_claims(
  driver_operation_id,fleet_run_id,claim_fence,claim_mode,control_operation_attempt,
  control_operation_lease_owner,reconciliation_owner,reconciliation_token,claim_expires_at)
 values(p_driver_operation_id,v_publication.fleet_run_id,coalesce(v_claim.claim_fence,0)+1,
  v_mode,p_control_operation_attempt,p_control_operation_lease_owner,p_reconciliation_owner,
  p_reconciliation_token,v_expiry)
 returning * into v_claim;
 insert into control.fleet_release_route_publication_recovery_route_heads(
  driver_operation_id,claim_fence,workshop_id,applied_generation,applied_digest,
  applied_disposition,applied_rendered_digest,applied_driver_operation_id,
  applied_effect_run_id,applied_fence_token,desired_generation,desired_digest,desired_disposition)
 select p_driver_operation_id,v_claim.claim_fence,state.workshop_id,state.applied_generation,
  state.applied_digest,state.applied_disposition,state.applied_rendered_digest,
  state.applied_driver_operation_id,state.applied_effect_run_id,state.applied_fence_token,
  state.desired_generation,state.desired_digest,state.desired_disposition
 from control.fleet_release_route_publication_owners owner
 join control.workshop_route_projection_state state using(workshop_id)
 where owner.driver_operation_id=p_driver_operation_id
  and state.applied_generation=owner.generation and state.applied_digest=owner.projection_digest
  and state.applied_disposition='present'
  and state.desired_generation=owner.generation and state.desired_digest=owner.projection_digest
  and state.desired_disposition='present'
  and ((v_publication.interrupted_phase<>'awaiting_worker_finalize'
        and state.applied_rendered_digest=owner.applied_rendered_digest
        and state.applied_fence_token=owner.applied_fence_token)
    or (v_publication.interrupted_phase='awaiting_worker_finalize'
        and state.applied_driver_operation_id=p_driver_operation_id
        and state.applied_effect_run_id is null
        and state.applied_fence_token=owner.route_fence_token
        and exists(select 1 from control.fleet_release_route_publication_records record
          where record.driver_operation_id=p_driver_operation_id and record.overlay_kind='candidate'
           and record.workshop_id=owner.workshop_id
           and record.rendered_digest=state.applied_rendered_digest)));
 get diagnostics v_exact=row_count;
 if v_exact<>v_publication.snapshot_count then
  raise exception 'release recovery route-head snapshot drifted' using errcode='40001';
 end if;
 return query select 'acquired',v_claim.claim_fence,v_claim.claim_mode;
end $function$;
create or replace function control.authorize_interrupted_immutable_release_route_exchange_unreceipted_v1(
 p_driver_operation_id uuid,p_control_operation_attempt integer,p_control_operation_lease_owner text,
 p_reconciliation_owner uuid,p_reconciliation_token uuid,p_claim_fence bigint,
 p_authorization_kind text,p_overlay_kind text,p_response jsonb
) returns text language plpgsql security definer set search_path=pg_catalog,control as $function$
declare v_publication control.fleet_release_route_publications%rowtype; v_claim_mode text; v_existing record;
begin
 if not control.lock_immutable_release_route_recovery_claim(p_driver_operation_id,p_control_operation_attempt,
  p_control_operation_lease_owner,p_reconciliation_owner,p_reconciliation_token,p_claim_fence) then return 'claim_lost'; end if;
 select * into v_publication from control.fleet_release_route_publications where driver_operation_id=p_driver_operation_id;
 select claim_mode into v_claim_mode from control.fleet_release_route_publication_recovery_claims
  where driver_operation_id=p_driver_operation_id and claim_fence=p_claim_fence;
 select authorization_kind,overlay_kind,response into v_existing from control.fleet_release_route_publication_recovery_authorizations
  where driver_operation_id=p_driver_operation_id and claim_fence=p_claim_fence
   and authorization_kind=p_authorization_kind;
 if found then return case when v_existing.overlay_kind is not distinct from p_overlay_kind
  and v_existing.response is not distinct from p_response then 'replay' else 'conflict' end; end if;
 if p_authorization_kind='dispose_overlay' then
  if v_claim_mode<>'write_cleanup' or p_response is not null
   or p_overlay_kind<>'maintenance'
   or v_publication.interrupted_phase not in ('maintenance_staging','maintenance_sealed')
   then return 'invalid'; end if;
  insert into control.fleet_release_route_publication_recovery_authorizations(
   driver_operation_id,claim_fence,authorization_kind,overlay_kind)
  values(p_driver_operation_id,p_claim_fence,'dispose_overlay',p_overlay_kind);
  return 'authorized';
 elsif p_authorization_kind='restore_prior' then
  if v_claim_mode<>'restore_prior' or (v_publication.external_effects_started_at is not null and not (
   (control.has_release_preupgrade_abort_certificate(p_driver_operation_id) and exists(
    select 1 from control.release_preupgrade_abort_runtime_observations where driver_operation_id=p_driver_operation_id and claim_fence=p_claim_fence))
    or (control.has_release_verified_restore_certificate(p_driver_operation_id) and exists(
    select 1 from control.release_verified_restore_runtime_observations where driver_operation_id=p_driver_operation_id and claim_fence=p_claim_fence))))
   or v_publication.prior_recorded_at is null or p_overlay_kind is not null
   or p_response is not null then return 'invalid'; end if;
  insert into control.fleet_release_route_publication_recovery_authorizations(
   driver_operation_id,claim_fence,authorization_kind) values(p_driver_operation_id,p_claim_fence,'restore_prior');
  return 'authorized';
 elsif p_authorization_kind='publish_candidate' then
  if v_claim_mode<>'forward_only' or p_overlay_kind is distinct from 'candidate'
   or v_publication.external_effects_started_at is null
   or v_publication.interrupted_phase not in ('candidate_staging','candidate_sealed','candidate_publication_started','awaiting_worker_finalize')
   or (v_publication.interrupted_phase='candidate_staging' and not exists(select 1
      from control.fleet_release_route_publication_recovery_candidate_seals seal
      where seal.driver_operation_id=p_driver_operation_id and seal.claim_fence=p_claim_fence
       and seal.record_count=v_publication.snapshot_count))
   or (v_publication.interrupted_phase<>'candidate_staging'
      and v_publication.candidate_sealed_count<>v_publication.snapshot_count)
   or not control.valid_immutable_release_route_completion_response(p_driver_operation_id,p_response) then return 'invalid'; end if;
  insert into control.fleet_release_route_publication_recovery_authorizations(
   driver_operation_id,claim_fence,authorization_kind,overlay_kind,response)
  values(p_driver_operation_id,p_claim_fence,'publish_candidate','candidate',p_response);
  return 'authorized';
 end if;
 return 'invalid';
end $function$;
create or replace function control.resolve_interrupted_immutable_release_route_publication_unsafe_v1(
 p_driver_operation_id uuid,p_control_operation_attempt integer,p_control_operation_lease_owner text,
 p_reconciliation_owner uuid,p_reconciliation_token uuid,p_claim_fence bigint,
 p_resolution_kind text,p_observation_evidence jsonb,p_candidate_response jsonb
) returns text language plpgsql security definer set search_path=pg_catalog,control as $function$
declare v_publication control.fleet_release_route_publications%rowtype;
 v_claim control.fleet_release_route_publication_recovery_claims%rowtype;
 v_existing control.fleet_release_route_publication_recovery_resolutions%rowtype;
 v_seal control.fleet_release_route_publication_recovery_candidate_seals%rowtype;
 v_selector text; v_device bigint; v_inode bigint; v_identity jsonb; v_exact integer;
begin
 if p_resolution_kind is null or p_resolution_kind not in ('candidate','prior','unstarted','inconclusive')
  or jsonb_typeof(p_observation_evidence) is distinct from 'object'
  or pg_column_size(p_observation_evidence)>16384
  or (select count(*) from jsonb_object_keys(p_observation_evidence))<>11
  or not (p_observation_evidence ?& array['protocol_version','driver_operation_id','fleet_run_id',
   'claim_fence','resolution_kind','observed_selector','observed_directory_device',
   'observed_directory_inode','observed_loaded_identity','maintenance_artifact','candidate_artifact'])
  or jsonb_typeof(p_observation_evidence->'protocol_version') is distinct from 'number'
  or jsonb_typeof(p_observation_evidence->'driver_operation_id') is distinct from 'string'
  or jsonb_typeof(p_observation_evidence->'fleet_run_id') is distinct from 'string'
  or jsonb_typeof(p_observation_evidence->'claim_fence') is distinct from 'number'
  or jsonb_typeof(p_observation_evidence->'resolution_kind') is distinct from 'string'
  or jsonb_typeof(p_observation_evidence->'observed_selector') not in ('string','null')
  or jsonb_typeof(p_observation_evidence->'observed_directory_device') not in ('number','null')
  or jsonb_typeof(p_observation_evidence->'observed_directory_inode') not in ('number','null')
  or jsonb_typeof(p_observation_evidence->'observed_loaded_identity') not in ('object','null')
  or jsonb_typeof(p_observation_evidence->'maintenance_artifact') not in ('object','null')
  or jsonb_typeof(p_observation_evidence->'candidate_artifact') not in ('object','null')
  or p_observation_evidence->'protocol_version'<>'1'::jsonb
  or p_observation_evidence->'driver_operation_id'<>to_jsonb(p_driver_operation_id)
  or p_observation_evidence->'claim_fence'<>to_jsonb(p_claim_fence)
  or p_observation_evidence->>'resolution_kind'<>p_resolution_kind then return 'invalid'; end if;
 if not control.lock_immutable_release_route_recovery_claim(p_driver_operation_id,p_control_operation_attempt,
  p_control_operation_lease_owner,p_reconciliation_owner,p_reconciliation_token,p_claim_fence) then return 'claim_lost'; end if;
 select * into v_publication from control.fleet_release_route_publications where driver_operation_id=p_driver_operation_id;
 select * into v_claim from control.fleet_release_route_publication_recovery_claims
  where driver_operation_id=p_driver_operation_id and claim_fence=p_claim_fence;
 if p_observation_evidence->'fleet_run_id'<>to_jsonb(v_publication.fleet_run_id) then return 'invalid'; end if;
 select * into v_existing from control.fleet_release_route_publication_recovery_resolutions
  where driver_operation_id=p_driver_operation_id and claim_fence=p_claim_fence;
 if found then return case when v_existing.resolution_kind=p_resolution_kind
  and v_existing.observation_evidence=p_observation_evidence
  and v_existing.candidate_response is not distinct from p_candidate_response
  then 'replay' else 'conflict' end; end if;
 v_selector:=p_observation_evidence->>'observed_selector';
 v_device:=(p_observation_evidence->>'observed_directory_device')::bigint;
 v_inode:=(p_observation_evidence->>'observed_directory_inode')::bigint;
 v_identity:=p_observation_evidence->'observed_loaded_identity';
 if v_identity='null'::jsonb then v_identity:=null; end if;
 if p_resolution_kind='candidate' then
  if v_publication.interrupted_phase='candidate_staging' then
   select * into v_seal from control.fleet_release_route_publication_recovery_candidate_seals
    where driver_operation_id=p_driver_operation_id and claim_fence=p_claim_fence;
   if not found then return 'observation_mismatch'; end if;
  else
   v_seal.selector:=v_publication.candidate_selector;
   v_seal.directory_device:=v_publication.candidate_directory_device;
   v_seal.directory_inode:=v_publication.candidate_directory_inode;
   v_seal.route_set_digest:=v_publication.candidate_route_set_digest;
   v_seal.record_count:=v_publication.candidate_sealed_count;
  end if;
  if v_claim.claim_mode<>'forward_only' or v_publication.external_effects_started_at is null
   or v_publication.interrupted_phase not in ('candidate_staging','candidate_sealed','candidate_publication_started','awaiting_worker_finalize')
   or v_seal.record_count<>v_publication.snapshot_count
   or v_selector<>v_seal.selector
   or v_device is distinct from v_seal.directory_device
   or v_inode is distinct from v_seal.directory_inode
   or not control.valid_release_route_loaded_identity(v_identity)
   or v_identity<>jsonb_build_object('protocol_version',1,'fleet_run_id',v_publication.fleet_run_id,
     'driver_operation_id',p_driver_operation_id,
     'original_global_fence_token',v_publication.original_global_fence_token,
     'overlay_kind','candidate','route_set_digest',v_seal.route_set_digest,
     'target_slot',v_publication.target_slot)
   or not exists(select 1 from control.fleet_release_route_publication_recovery_authorizations recovery_authorization
     where recovery_authorization.driver_operation_id=p_driver_operation_id and recovery_authorization.claim_fence=p_claim_fence
      and recovery_authorization.authorization_kind='publish_candidate' and recovery_authorization.response=p_candidate_response)
   or not control.valid_immutable_release_route_completion_response(p_driver_operation_id,p_candidate_response)
   then return 'observation_mismatch'; end if;
  if p_observation_evidence->'maintenance_artifact' is distinct from jsonb_build_object(
    'selector',v_publication.maintenance_selector,
    'directory_device',v_publication.maintenance_directory_device,
    'directory_inode',v_publication.maintenance_directory_inode,
    'loaded_identity',jsonb_build_object('protocol_version',1,'fleet_run_id',v_publication.fleet_run_id,
      'driver_operation_id',p_driver_operation_id,
      'original_global_fence_token',v_publication.original_global_fence_token,
      'overlay_kind','maintenance','route_set_digest',v_publication.maintenance_route_set_digest,
      'target_slot',v_publication.target_slot),'publication_started',true)
   or p_observation_evidence->'candidate_artifact' is distinct from jsonb_build_object(
    'selector',v_seal.selector,'directory_device',v_seal.directory_device,
    'directory_inode',v_seal.directory_inode,'loaded_identity',v_identity,
    'publication_started',true) then return 'observation_mismatch'; end if;
 elsif p_resolution_kind='prior' then
  if v_claim.claim_mode not in ('write_cleanup','restore_prior')
   or (v_publication.external_effects_started_at is not null and not (control.has_release_preupgrade_abort_certificate(p_driver_operation_id) or control.has_release_verified_restore_certificate(p_driver_operation_id))) or v_publication.prior_recorded_at is null
   or v_selector is distinct from v_publication.prior_selector
   or v_device is distinct from v_publication.prior_directory_device
   or v_inode is distinct from v_publication.prior_directory_inode
   or v_identity is distinct from v_publication.prior_loaded_identity
   or not control.valid_route_set_prior_selector_identity(v_selector,v_identity)
   or (v_claim.claim_mode='restore_prior' and not exists(select 1
     from control.fleet_release_route_publication_recovery_authorizations recovery_authorization
     where recovery_authorization.driver_operation_id=p_driver_operation_id and recovery_authorization.claim_fence=p_claim_fence
      and recovery_authorization.authorization_kind='restore_prior')) then return 'observation_mismatch'; end if;
 elsif p_resolution_kind='unstarted' then
  if v_claim.claim_mode<>'write_cleanup' or v_publication.interrupted_phase<>'maintenance_staging'
   or v_publication.prior_recorded_at is not null or v_publication.maintenance_count<>0
   or v_publication.maintenance_sealed_count is not null
   or v_publication.maintenance_publication_started_at is not null
   or v_publication.external_effects_started_at is not null or v_publication.candidate_count<>0
   or v_publication.candidate_sealed_count is not null or v_publication.candidate_publication_started_at is not null
   or v_selector in (v_publication.maintenance_selector,v_publication.candidate_selector)
   or v_device is null or v_device<=0 or v_inode is null or v_inode<=0
   or not control.valid_route_set_prior_selector_identity(v_selector,v_identity) then return 'observation_mismatch'; end if;
 elsif p_candidate_response is not null then return 'invalid'; end if;
 if p_resolution_kind in ('prior','unstarted') then
  if v_claim.claim_mode='write_cleanup' and
    (p_observation_evidence->'maintenance_artifact'<>'null'::jsonb
      or p_observation_evidence->'candidate_artifact'<>'null'::jsonb
      or not exists(select 1 from control.fleet_release_route_publication_recovery_authorizations recovery_authorization
       where recovery_authorization.driver_operation_id=p_driver_operation_id
        and recovery_authorization.claim_fence=p_claim_fence
        and recovery_authorization.authorization_kind='dispose_overlay'
        and recovery_authorization.overlay_kind='maintenance')) then return 'observation_mismatch';
  elsif v_claim.claim_mode='restore_prior' and
    (p_observation_evidence->'candidate_artifact' is distinct from case when (control.has_release_preupgrade_abort_certificate(p_driver_operation_id) or control.has_release_verified_restore_certificate(p_driver_operation_id)) then jsonb_build_object(
       'selector',v_publication.candidate_selector,'directory_device',v_publication.candidate_directory_device,
       'directory_inode',v_publication.candidate_directory_inode,'publication_started',false,
       'loaded_identity',jsonb_build_object('protocol_version',1,'fleet_run_id',v_publication.fleet_run_id,
        'driver_operation_id',p_driver_operation_id,'original_global_fence_token',v_publication.original_global_fence_token,
        'overlay_kind','candidate','route_set_digest',v_publication.candidate_route_set_digest,'target_slot',v_publication.target_slot)) else 'null'::jsonb end
      or p_observation_evidence->'maintenance_artifact' is distinct from jsonb_build_object(
       'selector',v_publication.maintenance_selector,
       'directory_device',v_publication.maintenance_directory_device,
       'directory_inode',v_publication.maintenance_directory_inode,
       'loaded_identity',jsonb_build_object('protocol_version',1,'fleet_run_id',v_publication.fleet_run_id,
        'driver_operation_id',p_driver_operation_id,
        'original_global_fence_token',v_publication.original_global_fence_token,
        'overlay_kind','maintenance','route_set_digest',v_publication.maintenance_route_set_digest,
        'target_slot',v_publication.target_slot),'publication_started',true)) then return 'observation_mismatch';
  end if;
 end if;
 -- Pre-external decisions are valid only while every frozen head is unchanged.
 if p_resolution_kind in ('prior','unstarted') then
  select count(*) into v_exact from control.fleet_release_route_publication_owners owner
   join control.fleet_release_route_publication_recovery_route_heads head
    on head.driver_operation_id=owner.driver_operation_id and head.workshop_id=owner.workshop_id
     and head.claim_fence=p_claim_fence
   join control.workshop_route_projection_state state on state.workshop_id=head.workshop_id
   where owner.driver_operation_id=p_driver_operation_id
    and head.applied_rendered_digest=owner.applied_rendered_digest
    and head.applied_fence_token=owner.applied_fence_token
    and state.applied_generation=head.applied_generation and state.applied_digest=head.applied_digest
    and state.applied_disposition=head.applied_disposition
    and state.applied_rendered_digest=head.applied_rendered_digest
    and state.applied_driver_operation_id is not distinct from head.applied_driver_operation_id
    and state.applied_effect_run_id is not distinct from head.applied_effect_run_id
    and state.applied_fence_token=head.applied_fence_token
    and state.desired_generation=head.desired_generation and state.desired_digest=head.desired_digest
    and state.desired_disposition=head.desired_disposition;
  if v_exact<>v_publication.snapshot_count then return 'snapshot_drift'; end if;
 end if;
 insert into control.fleet_release_route_publication_recovery_resolutions(
  driver_operation_id,fleet_run_id,claim_fence,control_operation_attempt,
  control_operation_lease_owner,reconciliation_owner,reconciliation_token_digest,
  claim_mode,resolution_kind,observation_evidence,candidate_response)
 values(p_driver_operation_id,v_publication.fleet_run_id,p_claim_fence,p_control_operation_attempt,
  p_control_operation_lease_owner,p_reconciliation_owner,
  control.release_route_recovery_token_digest(p_reconciliation_token),v_claim.claim_mode,
  p_resolution_kind,p_observation_evidence,p_candidate_response);
 return 'recorded';
exception when invalid_text_representation or numeric_value_out_of_range then return 'invalid';
end $function$;
create or replace function control.finish_interrupted_immutable_release_route_publication_unsafe_v1(
 p_driver_operation_id uuid,p_control_operation_attempt integer,p_control_operation_lease_owner text,
 p_reconciliation_owner uuid,p_reconciliation_token uuid,p_claim_fence bigint,
 p_resolution_kind text,p_decision_digest text
) returns table(outcome text,stored_response jsonb)
language plpgsql security definer set search_path=pg_catalog,control as $function$
declare v_publication control.fleet_release_route_publications%rowtype;
 v_resolution control.fleet_release_route_publication_recovery_resolutions%rowtype;
 v_terminal control.fleet_release_route_publication_recovery_terminals%rowtype;
 v_seal control.fleet_release_route_publication_recovery_candidate_seals%rowtype;
 v_response jsonb; v_expected_digest text; v_exact integer; v_changed integer;
begin
 select terminal.* into v_terminal
 from control.fleet_release_route_publication_recovery_terminals terminal
 join control.fleet_release_route_publication_recovery_resolutions resolution
  on resolution.driver_operation_id=terminal.driver_operation_id
   and resolution.claim_fence=terminal.claim_fence
 where terminal.driver_operation_id=p_driver_operation_id
  and terminal.claim_fence=p_claim_fence
  and terminal.control_operation_attempt=p_control_operation_attempt
  and terminal.control_operation_lease_owner=p_control_operation_lease_owner
  and terminal.reconciliation_owner=p_reconciliation_owner
  and resolution.reconciliation_token_digest=
    control.release_route_recovery_token_digest(p_reconciliation_token);
 if found then
  if v_terminal.resolution_kind=p_resolution_kind
   and v_terminal.decision_digest=p_decision_digest then
   return query select 'replay',v_terminal.response; return;
  end if;
  return query select 'conflict',null::jsonb; return;
 end if;
 if not control.lock_immutable_release_route_recovery_claim(p_driver_operation_id,p_control_operation_attempt,
  p_control_operation_lease_owner,p_reconciliation_owner,p_reconciliation_token,p_claim_fence) then
  return query select 'claim_lost',null::jsonb; return; end if;
 select * into v_publication from control.fleet_release_route_publications where driver_operation_id=p_driver_operation_id;
 select * into v_resolution from control.fleet_release_route_publication_recovery_resolutions
  where driver_operation_id=p_driver_operation_id and claim_fence=p_claim_fence;
 if not found or v_resolution.resolution_kind<>p_resolution_kind
  or v_resolution.control_operation_attempt<>p_control_operation_attempt
  or v_resolution.control_operation_lease_owner<>p_control_operation_lease_owner
  or v_resolution.reconciliation_owner<>p_reconciliation_owner
  or v_resolution.reconciliation_token_digest<>control.release_route_recovery_token_digest(p_reconciliation_token)
  then return query select 'resolution_absent',null::jsonb; return; end if;
 if p_resolution_kind='inconclusive' then return query select 'blocked',null::jsonb; return; end if;
 v_expected_digest:=control.release_route_recovery_decision_digest(p_driver_operation_id,
  v_publication.fleet_run_id,p_claim_fence,p_resolution_kind,
  v_resolution.observation_evidence,v_resolution.candidate_response);
 if p_decision_digest is distinct from v_expected_digest then
  return query select 'decision_mismatch',null::jsonb; return; end if;
 if p_resolution_kind='candidate' then
  if not control.valid_immutable_release_route_completion_response(p_driver_operation_id,
    v_resolution.candidate_response) then return query select 'state_drift',null::jsonb; return; end if;
  select count(*) into v_exact
  from control.fleet_release_route_publication_recovery_route_heads head
  join control.workshop_route_projection_state state on state.workshop_id=head.workshop_id
  where head.driver_operation_id=p_driver_operation_id and head.claim_fence=p_claim_fence
   and state.applied_generation=head.applied_generation and state.applied_digest=head.applied_digest
   and state.applied_disposition=head.applied_disposition
   and state.applied_rendered_digest=head.applied_rendered_digest
   and state.applied_driver_operation_id is not distinct from head.applied_driver_operation_id
   and state.applied_effect_run_id is not distinct from head.applied_effect_run_id
   and state.applied_fence_token=head.applied_fence_token
   and state.desired_generation=head.desired_generation and state.desired_digest=head.desired_digest
   and state.desired_disposition=head.desired_disposition;
  if v_exact<>v_publication.snapshot_count then
   return query select 'state_drift',null::jsonb; return;
  end if;
  select count(*) into v_exact
  from control.fleet_release_route_publication_recovery_route_heads head
  join control.fleet_release_route_publication_owners owner using(driver_operation_id,workshop_id)
  join lateral (select legacy.rendered_digest from control.fleet_release_route_publication_records legacy
     where v_publication.interrupted_phase<>'candidate_staging'
      and legacy.driver_operation_id=owner.driver_operation_id and legacy.workshop_id=owner.workshop_id
      and legacy.overlay_kind='candidate'
    union all select recovery.rendered_digest
     from control.fleet_release_route_publication_recovery_candidate_records recovery
     where v_publication.interrupted_phase='candidate_staging'
      and recovery.driver_operation_id=owner.driver_operation_id
      and recovery.claim_fence=p_claim_fence and recovery.workshop_id=owner.workshop_id) record on true
  where head.driver_operation_id=p_driver_operation_id and head.claim_fence=p_claim_fence
   and head.applied_rendered_digest=record.rendered_digest
   and head.applied_driver_operation_id=p_driver_operation_id
   and head.applied_effect_run_id is null and head.applied_fence_token=owner.route_fence_token;
  if v_exact=0 then
   update control.workshop_route_projection_state state set
    applied_rendered_digest=record.rendered_digest,applied_driver_operation_id=p_driver_operation_id,
    applied_effect_run_id=null,applied_fence_token=owner.route_fence_token,updated_at=now()
   from control.fleet_release_route_publication_owners owner
   join control.fleet_release_route_publication_recovery_route_heads head
    on head.driver_operation_id=owner.driver_operation_id and head.workshop_id=owner.workshop_id
     and head.claim_fence=p_claim_fence
   join lateral (select legacy.rendered_digest from control.fleet_release_route_publication_records legacy
      where v_publication.interrupted_phase<>'candidate_staging'
       and legacy.driver_operation_id=owner.driver_operation_id and legacy.workshop_id=owner.workshop_id
       and legacy.overlay_kind='candidate'
     union all select recovery.rendered_digest
      from control.fleet_release_route_publication_recovery_candidate_records recovery
      where v_publication.interrupted_phase='candidate_staging'
       and recovery.driver_operation_id=owner.driver_operation_id
       and recovery.claim_fence=p_claim_fence and recovery.workshop_id=owner.workshop_id) record on true
   where owner.driver_operation_id=p_driver_operation_id and state.workshop_id=owner.workshop_id
    and state.applied_generation=head.applied_generation and state.applied_digest=head.applied_digest
    and state.applied_disposition=head.applied_disposition
    and state.applied_rendered_digest=head.applied_rendered_digest
    and state.applied_driver_operation_id is not distinct from head.applied_driver_operation_id
    and state.applied_effect_run_id is not distinct from head.applied_effect_run_id
    and state.applied_fence_token=head.applied_fence_token
    and state.desired_generation=head.desired_generation and state.desired_digest=head.desired_digest
    and state.desired_disposition=head.desired_disposition;
   get diagnostics v_changed=row_count;
   if v_changed<>v_publication.snapshot_count then raise exception 'recovery candidate head drifted' using errcode='40001'; end if;
  elsif v_exact<>v_publication.snapshot_count then
   return query select 'state_drift',null::jsonb; return;
  end if;
  v_response:=v_resolution.candidate_response;
  if v_publication.interrupted_phase='candidate_staging' then
   select * into v_seal from control.fleet_release_route_publication_recovery_candidate_seals
    where driver_operation_id=p_driver_operation_id and claim_fence=p_claim_fence;
   if not found then return query select 'state_drift',null::jsonb; return; end if;
  else
   v_seal.selector:=v_publication.candidate_selector;
   v_seal.directory_device:=v_publication.candidate_directory_device;
   v_seal.directory_inode:=v_publication.candidate_directory_inode;
   v_seal.route_set_digest:=v_publication.candidate_route_set_digest;
  end if;
  insert into control.fleet_release_route_publication_completions(
   driver_operation_id,fleet_run_id,candidate_selector,candidate_directory_device,
   candidate_directory_inode,candidate_route_set_digest,target_slot,
   original_global_fence_token,stored_response)
  values(p_driver_operation_id,v_publication.fleet_run_id,v_seal.selector,
   v_seal.directory_device,v_seal.directory_inode,
   v_seal.route_set_digest,v_publication.target_slot,
   v_publication.original_global_fence_token,v_response);
  update control.deployment_driver_operations set state='succeeded',response=v_response,
   safe_error=null,execution_token=null,lease_expires_at=null,updated_at=now()
   where id=p_driver_operation_id and state='in_progress' and safe_error='runtime_outcome_unknown';
  get diagnostics v_changed=row_count;
  if v_changed<>1 then raise exception 'recovery driver completion drifted' using errcode='40001'; end if;
 else
  if (v_publication.external_effects_started_at is not null and not (control.has_release_preupgrade_abort_certificate(p_driver_operation_id) or control.has_release_verified_restore_certificate(p_driver_operation_id)))
   or (p_resolution_kind='unstarted' and (v_publication.interrupted_phase<>'maintenance_staging'
     or v_publication.prior_recorded_at is not null))
   or (p_resolution_kind='prior' and v_publication.prior_recorded_at is null) then
   return query select 'state_drift',null::jsonb; return;
  end if;
  select count(*) into v_exact from control.fleet_release_route_publication_owners owner
   join control.fleet_release_route_publication_recovery_route_heads head
    on head.driver_operation_id=owner.driver_operation_id and head.workshop_id=owner.workshop_id
     and head.claim_fence=p_claim_fence
   join control.workshop_route_projection_state state on state.workshop_id=head.workshop_id
   where owner.driver_operation_id=p_driver_operation_id
    and head.applied_rendered_digest=owner.applied_rendered_digest
    and head.applied_fence_token=owner.applied_fence_token
    and state.applied_generation=head.applied_generation and state.applied_digest=head.applied_digest
    and state.applied_disposition=head.applied_disposition
    and state.applied_rendered_digest=head.applied_rendered_digest
    and state.applied_driver_operation_id is not distinct from head.applied_driver_operation_id
    and state.applied_effect_run_id is not distinct from head.applied_effect_run_id
    and state.applied_fence_token=head.applied_fence_token
    and state.desired_generation=head.desired_generation and state.desired_digest=head.desired_digest
    and state.desired_disposition=head.desired_disposition;
  if v_exact<>v_publication.snapshot_count then return query select 'snapshot_drift',null::jsonb; return; end if;
  v_response:=jsonb_build_object('outcome','not_applied','driver_operation_id',p_driver_operation_id,
   'fleet_run_id',v_publication.fleet_run_id,'resolution_kind',p_resolution_kind,
   'decision_digest',p_decision_digest);
  update control.deployment_driver_operations set state='failed',response=null,
   safe_error='release_route_publication_not_applied',execution_token=null,lease_expires_at=null,updated_at=now()
   where id=p_driver_operation_id and state='in_progress' and safe_error='runtime_outcome_unknown';
  get diagnostics v_changed=row_count;
  if v_changed<>1 then raise exception 'recovery driver cancellation drifted' using errcode='40001'; end if;
 end if;
 update control.workshop_route_application_leases lease set state='idle',authority_kind=null,
  release_publication_id=null,generation=null,projection_digest=null,lease_owner=null,
  lease_token=null,lease_expires_at=null,heartbeat_at=null,quarantined_at=null,safe_error=null,
  initialization_required=false,updated_at=now()
 from control.fleet_release_route_publication_owners owner
 where owner.driver_operation_id=p_driver_operation_id and lease.workshop_id=owner.workshop_id
  and lease.state='quarantined' and lease.authority_kind='release-overlay'
  and lease.release_publication_id=p_driver_operation_id
  and lease.generation=owner.generation and lease.projection_digest=owner.projection_digest
  and lease.fence_token=owner.route_fence_token
  and lease.lease_owner=v_publication.original_instance_owner and lease.lease_token is null
  and lease.lease_expires_at is null and lease.quarantined_at is not null
  and lease.safe_error='release_route_publication_outcome_unknown';
 get diagnostics v_changed=row_count;
 if v_changed<>v_publication.snapshot_count then raise exception 'recovery route release drifted' using errcode='40001'; end if;
 update control.deployment_driver_resource_leases set state='idle',authority_kind=null,
  driver_operation_id=null,effect_run_id=null,route_set_publication_id=null,
  lease_owner=null,lease_token=null,lease_expires_at=null,heartbeat_at=null,
  quarantined_at=null,safe_error=null,updated_at=now()
 where resource_key='runtime/shared-odoo' and state='quarantined' and authority_kind='release'
  and driver_operation_id=p_driver_operation_id
  and lease_owner=v_publication.original_instance_owner and lease_token is null
  and lease_expires_at is null and quarantined_at is not null
  and safe_error='runtime_outcome_unknown'
  and fence_token=v_publication.original_global_fence_token;
 get diagnostics v_changed=row_count;
 if v_changed<>1 then raise exception 'recovery global release drifted' using errcode='40001'; end if;
 insert into control.fleet_release_route_publication_recovery_terminals(
  driver_operation_id,fleet_run_id,claim_fence,control_operation_attempt,
  control_operation_lease_owner,reconciliation_owner,resolution_kind,outcome,
  decision_digest,response)
 values(p_driver_operation_id,v_publication.fleet_run_id,p_claim_fence,p_control_operation_attempt,
  p_control_operation_lease_owner,p_reconciliation_owner,p_resolution_kind,
  case when p_resolution_kind='candidate' then 'applied_recovered' else 'not_applied' end,
 p_decision_digest,v_response);
 return query select case when p_resolution_kind='candidate' then 'applied_recovered' else 'not_applied' end,v_response;
end $function$;
create function control.finish_certified_release_verified_restore(p_driver uuid,p_attempt integer,p_owner text,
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
create or replace function control.worker_release_preupgrade_abort_eligible(p_operation uuid)
returns boolean language sql stable security definer set search_path=pg_catalog,control as $function$
 select exists(select 1 from control.deployment_driver_resource_leases resource
 join control.deployment_driver_operations driver on driver.id=resource.driver_operation_id
 where resource.resource_key='runtime/shared-odoo' and resource.state='quarantined'
  and resource.authority_kind='release' and driver.control_operation_id=p_operation
  and (control.read_release_preupgrade_abort_context(driver.id) is not null or control.read_release_verified_restore_context(driver.id) is not null))
$function$;
create function control.lock_release_verified_restore_access_context(p_driver uuid,p_attempt integer,p_owner text,
 p_reconciler uuid,p_token uuid,p_fence bigint) returns jsonb
language plpgsql security definer set search_path=pg_catalog,control as $function$
declare v_context jsonb;
begin
 v_context:=control.lock_release_verified_restore_context(p_driver,p_attempt,p_owner,p_reconciler,p_token,p_fence);
 if v_context is null or (select count(*) from control.release_verified_restore_tenant_receipts
  where driver_operation_id=p_driver and claim_fence=p_fence)<>jsonb_array_length(v_context->'tenants') then return null; end if;
 return v_context;
end $function$;
revoke all on function control.read_release_verified_restore_context(uuid) from public;
revoke all on function control.has_release_verified_restore_certificate(uuid) from public;
revoke all on function control.certify_release_verified_restore(uuid,integer,text) from public;
revoke all on function control.lock_release_verified_restore_context(uuid,integer,text,uuid,uuid,bigint) from public;
revoke all on function control.record_release_verified_restore_tenant(uuid,integer,text,uuid,uuid,bigint,uuid,jsonb) from public;
revoke all on function control.record_release_verified_restore_runtime(uuid,integer,text,uuid,uuid,bigint,jsonb) from public;
revoke all on function control.finish_certified_release_verified_restore(uuid,integer,text,uuid,uuid,bigint) from public;
revoke all on function control.lock_release_verified_restore_access_context(uuid,integer,text,uuid,uuid,bigint) from public;
do $migration$ begin if exists(select 1 from pg_roles where rolname='control_driver_ledger') then
grant execute on function control.certify_release_verified_restore(uuid,integer,text) to control_driver_ledger;
grant execute on function control.lock_release_verified_restore_context(uuid,integer,text,uuid,uuid,bigint) to control_driver_ledger;
grant execute on function control.record_release_verified_restore_tenant(uuid,integer,text,uuid,uuid,bigint,uuid,jsonb) to control_driver_ledger;
grant execute on function control.record_release_verified_restore_runtime(uuid,integer,text,uuid,uuid,bigint,jsonb) to control_driver_ledger;
grant execute on function control.finish_certified_release_verified_restore(uuid,integer,text,uuid,uuid,bigint) to control_driver_ledger;
grant execute on function control.lock_release_verified_restore_access_context(uuid,integer,text,uuid,uuid,bigint) to control_driver_ledger;
end if; end $migration$;
