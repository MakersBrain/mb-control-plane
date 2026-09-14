-- Release and reconciliation admissions stop quiescing on protocol mode.
--
-- The mode gate on these wrappers was a cutover quiesce: while the route-set
-- protocol activates, anything that might publish routes had to stand down so
-- two publishers could never exchange the gateway selector concurrently.
--
-- These five admissions publish no route generation. They admit a driver
-- operation and take resource leases (`runtime/shared-odoo`, release
-- reconciliation records); the routes a release implies are published through
-- the ordinary per-workshop projection path, which is now route-set native.
-- Keeping them gated would leave releases permanently answering `busy` after
-- activation, which is the opposite of what the quiesce was for.
--
-- Each wrapper therefore delegates to the same implementation it already
-- delegates to in `flat_v1`, in every mode. The surfaces that do publish route
-- generations -- projection, recovery maintenance, recovery restore and
-- startup -- keep their protocol gate, because that gate is what makes the
-- route-set path the single publisher.

create or replace function control.admit_release_driver_operation(
 p_control_operation_id uuid,p_control_operation_attempt integer,
 p_control_operation_lease_owner text,p_idempotency_key text,p_target_key text,
 p_fleet_run_id uuid,p_request_digest text,p_instance_owner uuid,
 p_execution_token uuid,p_resource_lease_token uuid,p_ttl_seconds integer
) returns table(outcome text,driver_operation_id uuid,fence_token bigint,
 stored_response jsonb,reserved_workshops uuid[])
language plpgsql security definer set search_path=pg_catalog,control as $function$
begin
 return query select * from control.admit_release_driver_operation_flat_v1(
  p_control_operation_id,p_control_operation_attempt,p_control_operation_lease_owner,
  p_idempotency_key,p_target_key,p_fleet_run_id,p_request_digest,p_instance_owner,
  p_execution_token,p_resource_lease_token,p_ttl_seconds);
end $function$;

create or replace function control.admit_release_driver_operation(
 p_control_operation_id uuid,p_control_operation_attempt integer,
 p_control_operation_lease_owner text,p_idempotency_key text,p_target_key text,
 p_fleet_run_id uuid,p_request_digest text,p_instance_owner uuid,
 p_execution_token uuid,p_resource_lease_token uuid,p_ttl_seconds integer,
 p_release_executor_protocol_version smallint
) returns table(outcome text,driver_operation_id uuid,fence_token bigint,
 stored_response jsonb,reserved_workshops uuid[])
language plpgsql security definer set search_path=pg_catalog,control as $function$
begin
 return query select * from control.admit_release_driver_operation_flat_v1(
  p_control_operation_id,p_control_operation_attempt,p_control_operation_lease_owner,
  p_idempotency_key,p_target_key,p_fleet_run_id,p_request_digest,p_instance_owner,
  p_execution_token,p_resource_lease_token,p_ttl_seconds,
  p_release_executor_protocol_version);
end $function$;

create or replace function control.admit_release_driver_operation(
 p_control_operation_id uuid,p_control_operation_attempt integer,
 p_control_operation_lease_owner text,p_idempotency_key text,p_target_key text,
 p_fleet_run_id uuid,p_request_digest text,p_instance_owner uuid,
 p_execution_token uuid,p_resource_lease_token uuid,p_ttl_seconds integer,
 p_release_executor_protocol_version smallint,
 p_release_route_snapshot_protocol_version smallint
) returns table(outcome text,driver_operation_id uuid,fence_token bigint,
 stored_response jsonb,reserved_workshops uuid[])
language plpgsql security definer set search_path=pg_catalog,control as $function$
begin
 return query select * from control.admit_release_driver_operation_flat_v1(
  p_control_operation_id,p_control_operation_attempt,p_control_operation_lease_owner,
  p_idempotency_key,p_target_key,p_fleet_run_id,p_request_digest,p_instance_owner,
  p_execution_token,p_resource_lease_token,p_ttl_seconds,
  p_release_executor_protocol_version,p_release_route_snapshot_protocol_version);
end $function$;

create or replace function control.admit_fleet_release_reconciliation(
 p_control_operation_id uuid,p_control_operation_attempt integer,
 p_control_operation_lease_owner text,p_idempotency_key text,p_target_key text,
 p_fleet_run_id uuid,p_request_digest text,p_instance_owner uuid,
 p_execution_token uuid,p_ttl_seconds integer
) returns table(outcome text,reconciliation_id uuid,driver_operation_id uuid,
 original_fence_token bigint,activation_identity jsonb,stored_response jsonb)
language plpgsql security definer set search_path=pg_catalog,control as $function$
begin
 return query select * from control.admit_fleet_release_reconciliation_flat_v1(
  p_control_operation_id,p_control_operation_attempt,p_control_operation_lease_owner,
  p_idempotency_key,p_target_key,p_fleet_run_id,p_request_digest,p_instance_owner,
  p_execution_token,p_ttl_seconds);
end $function$;

create or replace function control.admit_initial_release_reconciliation(
 p_control_operation_id uuid,p_control_operation_attempt integer,
 p_control_operation_lease_owner text,p_idempotency_key text,p_target_key text,
 p_request_digest text,p_instance_owner uuid,p_execution_token uuid,
 p_ttl_seconds integer
) returns table(outcome text,reconciliation_id uuid,driver_operation_id uuid,
 original_fence_token bigint,stored_evidence jsonb)
language plpgsql security definer set search_path=pg_catalog,control as $function$
begin
 return query select * from control.admit_initial_release_reconciliation_flat_v1(
  p_control_operation_id,p_control_operation_attempt,p_control_operation_lease_owner,
  p_idempotency_key,p_target_key,p_request_digest,p_instance_owner,p_execution_token,
  p_ttl_seconds);
end $function$;
