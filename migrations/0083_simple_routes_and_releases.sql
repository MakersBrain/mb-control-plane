-- Replace the route-set publication and fleet release protocols with plain state.
--
-- Routes: one control.workshop_routes row per workshop records whether it is
-- routed and whether it is behind its maintenance page. The driver renders
-- every route from control.gateway_routes after each change.
--
-- Releases: a release is an Odoo image with the addons baked in. The driver
-- snapshots, upgrades and rolls back the whole fleet in one request, so the
-- per-tenant adoption state machine, fleet runs, runtime slots, certificates
-- and recovery ledgers go away.

-- 1. Drop every protocol function. The list keeps the functions that ordinary
--    features (memberships, privacy, domains, scheduling) still use.
do $drop$
declare
    keep constant text[] := array[
        'accept_invitation_membership','admit_due_tenant_reconciliations',
        'admit_due_webshop_domain_reconciliations','admit_due_webshop_email_domain_reconciliations',
        'advance_webshop_domain_provider_deletion','assert_last_owner',
        'claim_privacy_export_cleanup','claim_webshop_domain','consume_data_subject_export',
        'current_workshop_id','discover_due_backup_memberships','enforce_subject_processing_hold',
        'erasure_lookup_available','insert_initial_workshop_owner',
        'insert_platform_deletion_recovery_point','legal_hold_applies',
        'lock_active_capability_registry','lock_live_invitation','maintain_retention_sequence',
        'mark_privacy_export_artifact_purged','purge_expired_data_subject_exports',
        'read_managed_invitation','read_privacy_subject_workshops',
        'record_transactional_outbox_delivery_event','reject_audit_mutation',
        'release_privacy_export_cleanup','renew_privacy_export_cleanup',
        'require_technical_admin','run_privacy_retention_batch','set_privacy_incident_deadline',
        'validate_data_subject_request_transition','validate_legal_hold_update',
        'validate_platform_role_update','validate_privacy_incident_update',
        'validate_privacy_platform_state','validate_processor_task_update',
        'validate_workshop_module_update'
    ];
    item record;
begin
    for item in
        select p.oid::regprocedure as signature
          from pg_proc p join pg_namespace n on n.oid=p.pronamespace
         where n.nspname='control' and not (p.proname = any(keep))
    loop
        execute format('drop function if exists %s cascade', item.signature);
    end loop;
end
$drop$;

-- 2. Drop the protocol tables.
drop table if exists
    control.bootstrap_pending_provision_receipts,
    control.bootstrap_provision_reclaims,
    control.deployment_driver_resource_leases,
    control.extension_volume_preparations,
    control.fleet_activation_intents,
    control.fleet_release_generation_retention_attempts,
    control.fleet_release_generation_retention_claims,
    control.fleet_release_generation_retention_subjects,
    control.fleet_release_reconciliations,
    control.fleet_release_route_publication_completions,
    control.fleet_release_route_publication_owners,
    control.fleet_release_route_publication_records,
    control.fleet_release_route_publication_recovery_authorizations,
    control.fleet_release_route_publication_recovery_candidate_records,
    control.fleet_release_route_publication_recovery_candidate_seals,
    control.fleet_release_route_publication_recovery_claims,
    control.fleet_release_route_publication_recovery_resolutions,
    control.fleet_release_route_publication_recovery_reviews,
    control.fleet_release_route_publication_recovery_route_heads,
    control.fleet_release_route_publication_recovery_runtime_observations,
    control.fleet_release_route_publication_recovery_terminals,
    control.fleet_release_route_publications,
    control.fleet_release_route_snapshot_items,
    control.fleet_release_route_snapshots,
    control.initial_release_forward_recoveries,
    control.initial_release_no_effect_recoveries,
    control.local_release_builds,
    control.pending_fleet_release_recoveries,
    control.release_build_requests,
    control.release_driver_reconciliations,
    control.release_preupgrade_abort_certificates,
    control.release_preupgrade_abort_runtime_observations,
    control.release_verified_restore_certificates,
    control.release_verified_restore_runtime_observations,
    control.release_verified_restore_tenant_receipts,
    control.route_set_generation_retention_attempts,
    control.route_set_generation_retention_claims,
    control.route_set_publication_protocol_state,
    control.route_set_startup_prepublication_aborts,
    control.runtime_release_slots,
    control.release_fleet_runs,
    control.workshop_route_application_leases,
    control.workshop_route_effect_reservations,
    control.workshop_route_effect_runs,
    control.workshop_route_set_publication_records,
    control.workshop_route_set_publication_resolutions,
    control.workshop_route_set_publication_snapshot,
    control.workshop_route_set_publication_targets,
    control.workshop_route_set_publications,
    control.workshop_route_set_startup_metadata,
    control.workshop_route_set_startup_recovery_claims,
    control.workshop_route_set_startup_recovery_resolutions,
    control.workshop_route_set_startup_recovery_terminals,
    control.workshop_route_set_startup_runtime_snapshot,
    control.workshop_route_startup_publications,
    control.workshop_route_startup_runtime_reservations
cascade;

-- 3. Routes.
create table control.workshop_routes (
    workshop_id uuid primary key references control.workshops(id) on delete cascade,
    present boolean not null,
    generation bigint not null default 1 check (generation > 0),
    maintenance boolean not null default false,
    updated_at timestamptz not null default now()
);

insert into control.workshop_routes(workshop_id,present,generation)
select workshop_id, desired_disposition='present', desired_generation
  from control.workshop_route_projection_state
 where desired_generation is not null
on conflict do nothing;

drop table if exists control.workshop_route_projections, control.workshop_route_projection_state cascade;

create view control.gateway_routes as
select route.workshop_id,
       database.id as database_id,
       database.database_ref,
       database.public_hostname,
       workshop.slug,
       coalesce((
           select case
                    when module.state in ('installing','enabled') then 'read_write'
                    when module.state in ('restricting','restricted') then 'read_only'
                    else 'absent'
                  end
             from control.workshop_modules module
             join control.service_instances paperless
               on paperless.workshop_id=module.workshop_id
              and paperless.service='paperless' and paperless.health='ready'
            where module.workshop_id=workshop.id and module.module_key='documents'
       ), 'absent') as paperless_mode,
       coalesce((
           select jsonb_agg(jsonb_build_object('hostname',domain.hostname,'canonical',domain.canonical)
                            order by domain.hostname)
             from control.webshop_domains domain
            where domain.workshop_id=workshop.id
              and domain.state in ('testing','active') and domain.desired_state='active'
       ), '[]'::jsonb) as custom_hostnames,
       route.maintenance
  from control.workshop_routes route
  join control.workshops workshop on workshop.id=route.workshop_id
  join control.odoo_databases database
    on database.workshop_id=route.workshop_id
   and database.kind='primary' and database.deleted_at is null
 where route.present;

comment on table control.workshop_routes is
    'Whether each workshop is routed and whether it serves its maintenance page.';
comment on view control.gateway_routes is
    'Every present gateway route, derived from current workshop state.';

-- 4. Releases: an Odoo image with the addons baked in. Every workshop runs the
--    active release; tenant_release_adoptions keeps one row per workshop that
--    records it, updated in place when a release is activated.
delete from control.tenant_release_adoptions where state <> 'active';
drop index if exists control.tenant_release_one_unfinished;
alter table control.tenant_release_adoptions
    drop constraint tenant_release_adoptions_workshop_id_database_id_release_id_key,
    drop constraint tenant_release_adoptions_state_check,
    drop column source_release_id,
    drop column operation_id,
    drop column backup_recovery_id,
    drop column source_schema_epoch,
    drop column target_schema_epoch,
    drop column started_at,
    drop column verified_at,
    drop column superseded_at,
    drop column failure_class,
    drop column evidence;
alter table control.tenant_release_adoptions alter column state set default 'active';
alter table control.tenant_release_adoptions alter column activated_at set default now();
alter table control.tenant_release_adoptions
    add constraint tenant_release_adoptions_state_check check (state='active');

alter table control.application_releases add column odoo_image text;
alter table control.application_releases add column capability_registry_version integer;
alter table control.application_releases add column failure text;
alter table control.application_releases add column activated_at timestamptz;
update control.application_releases
   set odoo_image = coalesce(odoo_runtime->>'deployment_ref', 'unknown'),
       capability_registry_version = coalesce((manifest->>'capability_registry_version')::integer, 1);
alter table control.application_releases drop constraint if exists application_releases_status_check;
alter table control.application_releases drop constraint if exists application_releases_id_check;
alter table control.application_releases drop constraint if exists application_releases_source_commit_check;
update control.application_releases
   set status = case when status in ('active','retained','failed') then status else 'published' end;
alter table control.application_releases
    drop column odoo_version,
    drop column odoo_subject_digest,
    drop column extension_subject_digest,
    drop column odoo_runtime,
    drop column extension_bundle,
    drop column pair_qualifications,
    drop column manifest_digest,
    drop column addon_versions,
    drop column compatibility,
    drop column bridge_contract,
    drop column change_class,
    drop column required_postconditions,
    drop column manifest,
    drop column signature_bundle_ref,
    drop column extension_signature_ref,
    drop column sbom_ref,
    drop column publication_request_digest,
    drop column schema_epoch;
alter table control.application_releases alter column source_commit drop not null;
alter table control.application_releases alter column odoo_image set not null;
alter table control.application_releases alter column capability_registry_version set not null;
alter table control.application_releases alter column status set default 'published';
alter table control.application_releases alter column published_at set default now();
alter table control.application_releases alter column publication_idempotency_key drop not null;
alter table control.application_releases
    add constraint application_releases_id_check
        check (id ~ '^[a-z0-9][a-z0-9._-]{0,99}$'),
    add constraint application_releases_source_commit_check
        check (source_commit is null or source_commit ~ '^[a-f0-9]{7,64}$'),
    add constraint application_releases_odoo_image_check
        check (length(odoo_image) between 1 and 512 and odoo_image ~ '^[A-Za-z0-9._/:@-]+$'),
    add constraint application_releases_status_check
        check (status in ('published','upgrading','active','retained','failed')),
    add constraint application_releases_registry_fk
        foreign key (capability_registry_version)
        references control.capability_registry_versions(version) on delete restrict;
create unique index application_releases_one_active
    on control.application_releases((true)) where status='active';
create unique index application_releases_one_upgrading
    on control.application_releases((true)) where status='upgrading';

comment on table control.application_releases is
    'Odoo release images. One is active; adopting another upgrades every workshop or rolls back.';

-- 5. Grants for the new objects.
do $grants$
begin
    if exists(select 1 from pg_roles where rolname='control_driver_ledger') then
        grant select on control.gateway_routes to control_driver_ledger;
        grant select, update on control.workshop_routes to control_driver_ledger;
        grant select on control.application_releases to control_driver_ledger;
    end if;
    if exists(select 1 from pg_roles where rolname='control_api') then
        grant select on control.workshop_routes to control_api;
        grant select on control.gateway_routes to control_api;
    end if;
    if exists(select 1 from pg_roles where rolname='control_release_worker') then
        grant select, update on control.application_releases to control_release_worker;
        grant select, update on control.tenant_release_adoptions to control_release_worker;
        grant select, update on control.workshop_modules to control_release_worker;
    end if;
    if exists(select 1 from pg_roles where rolname='control_provisioning_worker') then
        grant select, insert, update on control.workshop_routes to control_provisioning_worker;
        grant insert, update on control.tenant_release_adoptions to control_provisioning_worker;
    end if;
    if exists(select 1 from pg_roles where rolname='control_reconciliation_worker') then
        grant select, insert, update on control.workshop_routes to control_reconciliation_worker;
    end if;
    if exists(select 1 from pg_roles where rolname='control_lifecycle_worker') then
        grant select, insert, update on control.workshop_routes to control_lifecycle_worker;
    end if;
    if exists(select 1 from pg_roles where rolname='control_membership_worker') then
        grant select, insert, update on control.workshop_routes to control_membership_worker;
    end if;
end
$grants$;

-- 6. Periodic tenant reconciliation pauses while a release upgrade runs.
create or replace function control.admit_due_tenant_reconciliations(p_limit integer, p_tenant_domain text, p_trace_parent text, p_trace_state text)
 RETURNS TABLE(operation_id uuid, workshop_id uuid)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'control'
AS $function$
declare
    v_tenant record;
    v_inserted_id uuid;
    v_bucket bigint;
    v_after_id uuid;
begin
    if p_limit < 1 or p_limit > 500 then
        raise exception 'tenant reconciliation admission limit must be between 1 and 500'
            using errcode='22023';
    end if;
    if p_tenant_domain is null or length(p_tenant_domain) < 1
       or length(p_tenant_domain) > 253 or p_tenant_domain <> lower(p_tenant_domain)
       or p_tenant_domain !~ '^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$' then
        raise exception 'invalid tenant domain' using errcode='22023';
    end if;
    if p_trace_parent is not null
       and p_trace_parent !~ '^[0-9a-f]{2}-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$' then
        raise exception 'invalid trace parent' using errcode='22023';
    end if;
    if p_trace_state is not null
       and (length(p_trace_state) < 1 or length(p_trace_state) > 512
            or p_trace_state ~ '[\r\n]') then
        raise exception 'invalid trace state' using errcode='22023';
    end if;
    v_bucket := floor(extract(epoch from clock_timestamp()) / 21600)::bigint;

    select cursor.after_id into v_after_id
      from control.periodic_admission_cursors cursor
     where cursor.workflow='tenant-reconcile'
     for update;
    if not found then
        raise exception 'tenant reconciliation admission cursor is missing'
            using errcode='55000';
    end if;

    for v_tenant in
        select workshop.id as workshop_id,database.id as database_id,
               workshop.slug,database.database_ref,database.public_hostname,
               exists(select 1 from control.workshop_modules module
                       where module.workshop_id=workshop.id
                         and module.module_key='documents' and module.state='enabled')
                   as paperless_enabled,
               coalesce((select jsonb_agg(jsonb_build_object(
                           'hostname',domain.hostname,'canonical',domain.canonical)
                           order by domain.hostname)
                           from control.webshop_domains domain
                          where domain.workshop_id=workshop.id
                            and domain.state in ('testing','active')
                            and domain.desired_state='active'),'[]'::jsonb)
                   as custom_hostnames
          from control.workshops workshop
          join control.odoo_databases database on database.workshop_id=workshop.id
         where workshop.status in ('trial','active','past_due','restricted','suspended')
           and database.kind='primary' and database.deleted_at is null
           and database.public_hostname is not null
           and not exists(
               select 1 from control.application_releases release
                where release.status='upgrading'
           )
           and not exists(
               select 1 from control.operations operation
                where operation.workshop_id=workshop.id
                  and operation.state in ('pending','in_flight','awaiting_reconciliation')
                  and operation.kind in ('tenant.provision','tenant.reconcile',
                                         'tenant.lifecycle','odoo.release.adopt')
           )
         order by (v_after_id is not null and workshop.id <= v_after_id),workshop.id
         for update of workshop skip locked
         limit p_limit
    loop
        v_after_id := v_tenant.workshop_id;
        v_inserted_id := null;
        insert into control.operations(
            id,kind,queue,workshop_id,payload,correlation_id,idempotency_key,
            trace_parent,trace_state
        ) values (
            gen_random_uuid(),'tenant.reconcile','tenant-reconciliation',
            v_tenant.workshop_id,
            jsonb_build_object(
                'database_id',v_tenant.database_id,
                'database_ref',v_tenant.database_ref,
                'public_hostname',v_tenant.public_hostname,
                'paperless_hostname',format('docs-%s.%s',v_tenant.slug,p_tenant_domain),
                'paperless_enabled',v_tenant.paperless_enabled,
                'custom_hostnames',v_tenant.custom_hostnames,
                'reason','periodic_drift_reconciliation'
            ),
            gen_random_uuid(),
            format('periodic-reconcile:%s:%s',v_tenant.workshop_id,v_bucket),
            p_trace_parent,p_trace_state
        ) on conflict (kind,requested_by,idempotency_key) do nothing
        returning id into v_inserted_id;

        if v_inserted_id is null then
            continue;
        end if;
        operation_id := v_inserted_id;
        workshop_id := v_tenant.workshop_id;
        return next;
    end loop;

    update control.periodic_admission_cursors
       set after_id=v_after_id,updated_at=clock_timestamp()
     where workflow='tenant-reconcile';
end
$function$;
