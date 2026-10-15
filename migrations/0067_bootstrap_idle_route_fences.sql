-- Startup admission advances route fences even when a pending workshop stays unrouted.
-- The idle empty authority shape, not the monotonic fence counter, proves absence.

create or replace function control.initial_release_bootstrap_eligible() returns boolean
language sql stable security definer set search_path=pg_catalog,control as $$
select
 not exists(select 1 from control.application_releases where status in ('active','retained'))
 and not exists(select 1 from control.runtime_release_slots where activated_at is not null or state in ('active','retained'))
 and not exists(select 1 from control.tenant_release_adoptions)
 and not exists(select 1 from control.service_instances)
 and not exists(select 1 from pg_database physical join control.odoo_databases desired on desired.database_ref=physical.datname)
 and not exists(select 1 from control.release_fleet_runs)
 and not exists(select 1 from control.workshop_route_projections)
 and not exists(select 1 from control.workshop_route_application_leases where state<>'idle' or initialization_required or lease_owner is not null or lease_token is not null or lease_expires_at is not null or authority_kind is not null or safe_error is not null or generation is not null or projection_digest is not null or driver_operation_id is not null or effect_run_id is not null or route_set_publication_id is not null or release_publication_id is not null)
 and not exists(select 1 from control.audit_events where action='release.activate_initial')
 and not exists(select 1 from control.workshops w where w.status<>'provisioning'
   or (select count(*) from control.odoo_databases d where d.workshop_id=w.id)<>1
   or not exists(select 1 from control.odoo_databases d
      join control.operations o on o.workshop_id=w.id and o.kind='tenant.provision'
      join control.deployment_driver_operations driver on driver.workshop_id=w.id
       and driver.idempotency_key=o.id::text and driver.action='provision'
      where d.workshop_id=w.id and d.kind='primary' and d.state='provisioning'
       and d.deleted_at is null and d.service_instance_id is null
       and d.last_restored_at is null and d.source_database_id is null
       and o.queue='tenant-provisioning' and o.state='dead_letter' and o.payload->>'database_id'=d.id::text
       and o.payload->>'database_ref'=d.database_ref
       and driver.state='failed' and driver.safe_error in ('request_rejected','active_release_missing')))
 and not exists(select 1 from control.odoo_databases d where not exists(select 1 from control.workshops w where w.id=d.workshop_id))
 and not exists(select 1 from control.deployment_driver_operations d where d.workshop_id is not null
    and (d.action<>'provision' or d.state<>'failed' or d.safe_error not in ('request_rejected','active_release_missing')))
 and not exists(select 1 from control.operations o where o.workshop_id is not null
    and o.state in ('in_flight','awaiting_reconciliation'));
$$;

create or replace function control.reclaim_bootstrap_pending_provision(
 p_control_operation_id uuid,p_attempt integer,p_owner text,
 p_workshop_id uuid,p_database_id uuid,p_idempotency_key text,p_request_digest text
) returns boolean language plpgsql security definer set search_path=pg_catalog,control as $$
declare
 v_driver control.deployment_driver_operations%rowtype;
 v_receipt control.bootstrap_pending_provision_receipts%rowtype;
begin
 if p_control_operation_id is null or p_attempt is null or p_attempt<=0
 or p_owner is null or btrim(p_owner)='' or p_workshop_id is null or p_database_id is null
 or p_idempotency_key is distinct from p_control_operation_id::text
 or p_request_digest is null or p_request_digest !~ '^[a-f0-9]{64}$' then return false; end if;
 perform 1 from control.operations where id=p_control_operation_id for update;
 if not exists(select 1 from control.operations o
  join control.odoo_databases d on d.id=p_database_id and d.workshop_id=p_workshop_id
  join control.workshops w on w.id=p_workshop_id
  where o.id=p_control_operation_id and o.kind='tenant.provision' and o.queue='tenant-provisioning'
  and o.workshop_id=p_workshop_id and o.state='in_flight' and o.attempt=p_attempt
  and o.leased_by=p_owner and o.lease_expires_at>clock_timestamp()
  and o.payload->>'database_id'=p_database_id::text and o.payload->>'database_ref'=d.database_ref
  and w.status='provisioning' and d.kind='primary' and d.state='provisioning'
  and d.deleted_at is null and d.service_instance_id is null) then return false; end if;
 select * into v_driver from control.deployment_driver_operations
 where workshop_id=p_workshop_id and action='provision' and idempotency_key=p_idempotency_key for update;
 if not found or v_driver.request_digest is distinct from p_request_digest
 or v_driver.state is distinct from 'failed'
 or v_driver.safe_error is null or v_driver.safe_error not in ('request_rejected','active_release_missing') then return false; end if;
 select * into v_receipt from control.bootstrap_pending_provision_receipts
 where driver_operation_id=v_driver.id;
 if not found or v_receipt.control_operation_id<>p_control_operation_id
 or v_receipt.workshop_id<>p_workshop_id or v_receipt.database_id<>p_database_id
 or v_receipt.request_digest<>p_request_digest then return false; end if;
 perform 1 from control.application_releases where id=v_receipt.release_id and status='active' for share;
 if not found or exists(select 1 from control.bootstrap_provision_reclaims where driver_operation_id=v_driver.id)
 or exists(select 1 from control.service_instances where workshop_id=p_workshop_id)
 or exists(select 1 from control.tenant_release_adoptions where workshop_id=p_workshop_id)
 or exists(select 1 from control.workshop_route_projections where workshop_id=p_workshop_id)
 or exists(select 1 from control.workshop_route_application_leases where workshop_id=p_workshop_id
  and (state<>'idle' or initialization_required or lease_owner is not null or lease_token is not null or lease_expires_at is not null or authority_kind is not null or safe_error is not null or generation is not null or projection_digest is not null
   or driver_operation_id is not null or effect_run_id is not null or route_set_publication_id is not null or release_publication_id is not null))
 or exists(select 1 from pg_database db join control.odoo_databases d on d.database_ref=db.datname where d.id=p_database_id)
 or not exists(select 1 from control.operations where id=p_control_operation_id and lease_expires_at>clock_timestamp()) then return false; end if;
 insert into control.bootstrap_provision_reclaims(driver_operation_id,control_operation_id,workshop_id,database_id,
 release_id,request_digest,operation_attempt,operation_owner)
 values(v_driver.id,p_control_operation_id,p_workshop_id,p_database_id,v_receipt.release_id,p_request_digest,p_attempt,p_owner);
 update control.deployment_driver_operations set state='in_progress',safe_error=null,response=null,updated_at=clock_timestamp()
 where id=v_driver.id;
 return true;
end $$;
