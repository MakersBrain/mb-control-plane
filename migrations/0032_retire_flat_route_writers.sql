-- Retire the selected-generation ("flat") and staged route writers.
--
-- Route-set publication is the only protocol (see 0027), so the original
-- per-workshop application, recovery-maintenance admission and startup
-- rebuild writers have no remaining caller.  Drop them together with the
-- layered implementations they delegated to.  Release and reconciliation
-- admissions publish no route generation and keep their original functions.
--
-- Startup admission still reuses the complete effect-run semantics of the
-- startup rebuild reservation: `admit_route_set_startup_publication` (0034)
-- calls `admit_startup_route_rebuild_generation_v1` and
-- `finish_startup_route_rebuild_v2`.  Those, the implementation they wrap and
-- `finish_startup_route_rebuild` stay, closed to every runtime role.

-- Per-workshop route application (normal projection publication).
drop function control.admit_workshop_route_application(
 uuid,integer,text,uuid,text,text,text,bigint,text,uuid,uuid,uuid,integer);
drop function control.admit_workshop_route_application_v1(
 uuid,integer,text,uuid,text,text,text,bigint,text,uuid,uuid,uuid,integer);
drop function control.renew_workshop_route_application(
 uuid,uuid,integer,text,uuid,uuid,uuid,bigint,integer);
drop function control.finish_workshop_route_application(
 uuid,uuid,uuid,uuid,bigint,text,jsonb,text,text);
drop function control.finish_workshop_route_application_v1(
 uuid,uuid,uuid,uuid,bigint,text,jsonb,text,text);

-- Recovery-maintenance admission and exit claim.  Entry and exit completion
-- (`begin_workshop_route_maintenance`, `finish_workshop_route_maintenance_*`)
-- remain: the driver still completes maintenance through them.
drop function control.admit_workshop_route_maintenance(
 uuid,integer,text,uuid,text,text,text,uuid,uuid,uuid,integer);
drop function control.claim_workshop_route_maintenance_exit(
 uuid,uuid,integer,text,uuid,uuid,uuid,integer);

-- Staged (protocol v1) startup publication, superseded by the route-set
-- startup protocol of 0034, and its interruption claim and recovery.
drop function control.claim_interrupted_startup_route_publication(uuid,uuid,integer);
drop function control.finish_interrupted_startup_route_publication(
 uuid,uuid,uuid,text,text,bigint,bigint,uuid,text,jsonb);
drop function control.admit_staged_startup_route_publication(
 uuid,text,text,uuid,uuid,uuid,uuid,integer,smallint);
drop function control.record_staged_startup_route_prior(
 uuid,uuid,uuid,uuid,uuid,bigint,text,bigint,bigint,uuid,text);
drop function control.begin_staged_startup_route_publication(uuid,uuid,uuid,uuid,uuid,bigint);
drop function control.read_staged_startup_route_batch(
 uuid,uuid,uuid,uuid,uuid,bigint,uuid,integer);
drop function control.record_staged_startup_route_candidate(
 uuid,uuid,uuid,uuid,uuid,bigint,uuid,uuid,bigint,text,text,text,bigint,text,jsonb,text,jsonb);
drop function control.seal_staged_startup_route_publication(
 uuid,uuid,uuid,uuid,uuid,bigint,integer,text);
drop function control.start_staged_startup_route_publication(
 uuid,uuid,uuid,uuid,uuid,bigint,text);
drop function control.observe_staged_startup_route_publication(
 uuid,uuid,uuid,uuid,uuid,bigint,text,uuid,text);
drop function control.finish_staged_startup_route_publication(
 uuid,uuid,uuid,uuid,uuid,bigint,jsonb);
drop function control.abort_staged_startup_route_publication(
 uuid,uuid,uuid,uuid,uuid,bigint,text,bigint,bigint,uuid,text);

-- Startup route rebuild writers other than the reservation and finalization
-- that route-set startup admission reuses.
drop function control.read_startup_route_rebuild_batch(
 uuid,uuid,uuid,uuid,bigint,uuid,integer);
drop function control.initialize_startup_route_projection(
 uuid,uuid,uuid,uuid,uuid,bigint,uuid,text,text,jsonb,text);
drop function control.begin_startup_route_rebuild(uuid,uuid,uuid,uuid,uuid,bigint);
drop function control.renew_startup_route_rebuild(uuid,uuid,uuid,uuid,uuid,bigint,integer);
drop function control.record_startup_route_candidate(
 uuid,uuid,uuid,uuid,uuid,bigint,text,jsonb);
drop function control.record_startup_route_candidate_v2(
 uuid,uuid,uuid,uuid,uuid,bigint,uuid,bigint,text,text,text,bigint,text,jsonb);
drop function control.read_startup_route_projection_source(
 uuid,uuid,uuid,uuid,uuid,bigint,uuid,text);
drop function control.assert_startup_route_global_fence(uuid,uuid,uuid,uuid,bigint);
drop function control.assert_startup_route_workshop_fence(
 uuid,uuid,uuid,uuid,uuid,bigint,uuid,bigint,text,text,text,bigint);

-- The startup reservation implementation keeps no public entry point; only
-- the route-set startup admission reaches it through the wrapper below.
alter function control.admit_startup_route_rebuild(
 uuid,text,text,uuid,uuid,uuid,uuid,integer
) rename to admit_startup_route_rebuild_impl;

create function control.admit_startup_route_rebuild_generation_v1(
 p_boot_id uuid,p_idempotency_key text,p_request_digest text,p_instance_owner uuid,
 p_execution_token uuid,p_global_lease_token uuid,p_route_lease_token uuid,
 p_ttl_seconds integer
) returns table(outcome text,effect_run_id uuid,global_fence_token bigint,
 reserved_count integer,stored_response jsonb)
language plpgsql security definer set search_path=pg_catalog,control as $function$
declare v_mode text;
begin
 select mode into strict v_mode from control.route_set_publication_protocol_state
 where singleton for update;
 if v_mode<>'generation_v1' then
  return query select 'busy'::text,null::uuid,null::bigint,null::integer,null::jsonb;
  return;
 end if;
 return query select * from control.admit_startup_route_rebuild_impl(
  p_boot_id,p_idempotency_key,p_request_digest,p_instance_owner,p_execution_token,
  p_global_lease_token,p_route_lease_token,p_ttl_seconds);
end $function$;

revoke all on function control.admit_startup_route_rebuild_impl(
 uuid,text,text,uuid,uuid,uuid,uuid,integer) from public;
revoke all on function control.admit_startup_route_rebuild_generation_v1(
 uuid,text,text,uuid,uuid,uuid,uuid,integer) from public;

do $migration$
declare v_role text;
begin
 for v_role in select unnest(array[
  'control_api','control_tenant_api','control_driver_ledger','control_backup_scheduler',
  'control_email_worker','control_inventory_worker','control_invoice_worker',
  'control_lifecycle_worker','control_membership_worker','control_privacy_worker',
  'control_provisioning_worker','control_reconciliation_worker','control_release_worker',
  -- Retain revocation for historical/development roles too: the renamed
  -- function preserves any explicit ACL attached to its old public identity.
  'control_worker','control_worker_tenant','control_driver_tenant','control_mail_gateway',
  'control_extraction_broker','control_migration'
 ]) loop
  if exists(select 1 from pg_roles where rolname=v_role) then
   execute format('revoke all on function control.admit_startup_route_rebuild_impl(uuid,text,text,uuid,uuid,uuid,uuid,integer) from %I',v_role);
   execute format('revoke all on function control.admit_startup_route_rebuild_generation_v1(uuid,text,text,uuid,uuid,uuid,uuid,integer) from %I',v_role);
  end if;
 end loop;
end $migration$;
