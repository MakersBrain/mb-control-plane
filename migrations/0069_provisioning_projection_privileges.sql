-- Tenant provisioning records the verified driver result before publishing its
-- route, then advances the workshop and admits owner reconciliation. The
-- provisioning identity needs only these projection writes, not release edits.
do $migration$
begin
    if exists(select 1 from pg_roles where rolname='control_provisioning_worker') then
        grant update(service_instance_id,state) on control.odoo_databases
            to control_provisioning_worker;
        grant update(status,version) on control.workshops
            to control_provisioning_worker;
        grant select on control.application_releases,control.capability_registry_versions,
            control.tenant_release_adoptions,control.workshop_modules,control.webshop_domains
            to control_provisioning_worker;
        create policy webshop_domains_provisioning_read on control.webshop_domains
            for select to control_provisioning_worker
            using (workshop_id=control.current_workshop_id());
        grant insert(id,workshop_id,database_id,release_id,registry_version,state,
            operation_id,target_schema_epoch,started_at,verified_at,activated_at,evidence)
            on control.tenant_release_adoptions to control_provisioning_worker;
    end if;
end
$migration$;
