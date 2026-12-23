-- MakersBrain control-plane schema, squashed from migrations 0001-0083.
--
-- Four database roles:
--   control             owns the schema and runs migrations (bypasses RLS as owner)
--   control_app         the platform API, every worker queue and the scheduler
--   control_tenant_api  workshop-scoped API requests; row-level security limits
--                       each transaction to control.current_workshop_id()
--   control_driver      the deployment driver
-- Runtime roles are created by infrastructure. Grants are conditional so the
-- schema also installs in a database without them (schema-only tests).

SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET transaction_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

CREATE SCHEMA control;

CREATE FUNCTION control.accept_invitation_membership(p_invitation_id uuid, p_token_generation integer, p_user_id uuid, p_command_id uuid) RETURNS TABLE(workshop_id uuid, authority_epoch integer)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'control'
    AS $$
declare
    v_invitation control.invitations%rowtype;
    v_epoch integer;
begin
    select invitation.* into v_invitation
      from control.invitations invitation
     where invitation.id = p_invitation_id
       and invitation.token_generation = p_token_generation
     for update;
    if not found
       or v_invitation.accepted_at is not null
       or v_invitation.revoked_at is not null
       or v_invitation.expires_at <= now()
       or not exists (
           select 1 from control.users user_row
            where user_row.id = p_user_id
              and user_row.email = v_invitation.email
       )
       or not exists (
           select 1 from control.commands command
            where command.id = p_command_id
              and command.actor_user_id = p_user_id
              and command.scope = 'workshop:' || v_invitation.workshop_id::text
              and command.command_kind = 'invitation.accept'
              and command.state = 'admitted'
       ) then
        raise exception using
            errcode = '42501',
            message = 'invitation membership capability rejected';
    end if;

    insert into control.memberships(workshop_id, user_id, role)
    values (v_invitation.workshop_id, p_user_id, v_invitation.role)
    on conflict on constraint memberships_pkey do update set
        role = excluded.role,
        status = 'active',
        revoked_at = null,
        authority_epoch = control.memberships.authority_epoch + 1
    returning control.memberships.authority_epoch into v_epoch;

    update control.invitations invitation
       set accepted_at = now(), accepted_user_id = p_user_id
     where invitation.id = v_invitation.id
       and invitation.workshop_id = v_invitation.workshop_id
       and invitation.accepted_at is null
       and invitation.revoked_at is null;
    if not found then
        raise exception using
            errcode = '40001',
            message = 'invitation acceptance target was lost';
    end if;

    return query select v_invitation.workshop_id, v_epoch;
end
$$;

CREATE FUNCTION control.admit_due_tenant_reconciliations(p_limit integer, p_tenant_domain text, p_trace_parent text, p_trace_state text) RETURNS TABLE(operation_id uuid, workshop_id uuid)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'control'
    AS $_$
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
$_$;

CREATE FUNCTION control.admit_due_webshop_domain_reconciliations(p_limit integer, p_trace_parent text, p_trace_state text) RETURNS TABLE(operation_id uuid, workshop_id uuid, domain_id uuid)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'control'
    AS $_$
declare
    v_domain record;
    v_operation_id uuid;
    v_inserted_id uuid;
    v_bucket bigint;
    v_changed bigint;
    v_after_id uuid;
begin
    if p_limit < 1 or p_limit > 500 then
        raise exception 'webshop domain admission limit must be between 1 and 500'
            using errcode='22023';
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
    v_bucket := floor(extract(epoch from clock_timestamp()) / 300)::bigint;

    select cursor.after_id into v_after_id
      from control.periodic_admission_cursors cursor
     where cursor.workflow='webshop-domain'
     for update;
    if not found then
        raise exception 'webshop domain admission cursor is missing'
            using errcode='55000';
    end if;

    for v_domain in
        select domain.id,domain.workshop_id,domain.version,
               domain.desired_state='disconnected'
                   and domain.redirect_target is not null as restore_platform_canonical
          from control.webshop_domains domain
         where ((domain.desired_state='active'
                 and domain.state in ('dns_pending','certificate_pending','testing')
                 and domain.ownership_verified_at is not null)
             or (domain.desired_state='disconnected'
                 and domain.state in ('disconnecting','action_required')))
           and not exists (
               select 1 from control.operations operation
                where operation.id=domain.operation_id
                  and operation.state in ('pending','in_flight','awaiting_reconciliation')
           )
           and not (domain.desired_state='disconnected'
               and domain.provider_ref is not null
               and exists (
                   select 1
                     from control.webshop_domain_provider_deletion_attempts attempt
                    where attempt.domain_id=domain.id
                      and attempt.workshop_id=domain.workshop_id
                      and attempt.provider_ref=domain.provider_ref
                      and attempt.state='budget_exhausted'
               ))
         order by (v_after_id is not null and domain.id <= v_after_id),domain.id
         for update skip locked
         limit p_limit
    loop
        v_after_id := v_domain.id;
        v_operation_id := gen_random_uuid();
        v_inserted_id := null;
        insert into control.operations(
            id,kind,queue,workshop_id,payload,correlation_id,idempotency_key,
            trace_parent,trace_state
        ) values (
            v_operation_id,'webshop-domain.reconcile','tenant-reconciliation',
            v_domain.workshop_id,
            jsonb_build_object(
                'domain_id',v_domain.id,
                'reason','periodic_observation',
                'restore_platform_canonical',v_domain.restore_platform_canonical
            ),
            gen_random_uuid(),
            format('periodic-domain:%s:%s',v_domain.id,v_bucket),
            p_trace_parent,p_trace_state
        ) on conflict (kind,requested_by,idempotency_key) do nothing
        returning id into v_inserted_id;

        if v_inserted_id is null then
            continue;
        end if;

        update control.webshop_domains domain
           set operation_id=v_inserted_id,updated_at=now(),version=version+1
         where domain.id=v_domain.id
           and domain.workshop_id=v_domain.workshop_id
           and domain.version=v_domain.version
           and ((domain.desired_state='active'
                 and domain.state in ('dns_pending','certificate_pending','testing')
                 and domain.ownership_verified_at is not null)
             or (domain.desired_state='disconnected'
                 and domain.state in ('disconnecting','action_required')))
           and not exists (
               select 1 from control.operations operation
                where operation.id=domain.operation_id
                  and operation.state in ('pending','in_flight','awaiting_reconciliation')
           )
           and not (domain.desired_state='disconnected'
               and domain.provider_ref is not null
               and exists (
                   select 1
                     from control.webshop_domain_provider_deletion_attempts attempt
                    where attempt.domain_id=domain.id
                      and attempt.workshop_id=domain.workshop_id
                      and attempt.provider_ref=domain.provider_ref
                      and attempt.state='budget_exhausted'
               ));
        get diagnostics v_changed = row_count;
        if v_changed <> 1 then
            raise exception 'webshop domain claim lost its compare-and-set'
                using errcode='40001';
        end if;

        operation_id := v_inserted_id;
        workshop_id := v_domain.workshop_id;
        domain_id := v_domain.id;
        return next;
    end loop;

    update control.periodic_admission_cursors
       set after_id=v_after_id,updated_at=clock_timestamp()
     where workflow='webshop-domain';
end
$_$;

CREATE FUNCTION control.admit_due_webshop_email_domain_reconciliations(p_limit integer, p_trace_parent text, p_trace_state text) RETURNS TABLE(operation_id uuid, workshop_id uuid, email_domain_id uuid)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'control'
    AS $_$
declare
    v_domain record;
    v_operation_id uuid;
    v_inserted_id uuid;
    v_bucket bigint;
    v_changed bigint;
    v_after_id uuid;
begin
    if p_limit < 1 or p_limit > 500 then
        raise exception 'webshop email domain admission limit must be between 1 and 500'
            using errcode='22023';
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
    v_bucket := floor(extract(epoch from clock_timestamp()) / 300)::bigint;

    select cursor.after_id into v_after_id
      from control.periodic_admission_cursors cursor
     where cursor.workflow='webshop-email-domain'
     for update;
    if not found then
        raise exception 'webshop email domain admission cursor is missing'
            using errcode='55000';
    end if;

    for v_domain in
        select domain.id,domain.workshop_id,domain.version
          from control.webshop_email_domains domain
         where ((domain.desired_state='active'
                 and domain.state in ('registering','dns_pending','testing'))
             or (domain.desired_state='disconnected'
                 and domain.state in ('disconnecting','action_required')))
           and not exists (
               select 1 from control.operations operation
                where operation.id=domain.operation_id
                  and operation.state in ('pending','in_flight','awaiting_reconciliation')
           )
         order by (v_after_id is not null and domain.id <= v_after_id),domain.id
         for update skip locked
         limit p_limit
    loop
        v_after_id := v_domain.id;
        v_operation_id := gen_random_uuid();
        v_inserted_id := null;
        insert into control.operations(
            id,kind,queue,workshop_id,payload,correlation_id,idempotency_key,
            trace_parent,trace_state
        ) values (
            v_operation_id,'webshop-email-domain.reconcile','tenant-reconciliation',
            v_domain.workshop_id,
            jsonb_build_object(
                'email_domain_id',v_domain.id,
                'reason','periodic_observation'
            ),
            gen_random_uuid(),
            format('periodic-email-domain:%s:%s',v_domain.id,v_bucket),
            p_trace_parent,p_trace_state
        ) on conflict (kind,requested_by,idempotency_key) do nothing
        returning id into v_inserted_id;

        -- A terminal operation from this admission window remains terminal.
        -- A later window may observe and admit the domain again.
        if v_inserted_id is null then
            continue;
        end if;

        update control.webshop_email_domains domain
           set operation_id=v_inserted_id,updated_at=now(),version=version+1
         where domain.id=v_domain.id
           and domain.workshop_id=v_domain.workshop_id
           and domain.version=v_domain.version
           and ((domain.desired_state='active'
                 and domain.state in ('registering','dns_pending','testing'))
             or (domain.desired_state='disconnected'
                 and domain.state in ('disconnecting','action_required')))
           and not exists (
               select 1 from control.operations operation
                where operation.id=domain.operation_id
                  and operation.state in ('pending','in_flight','awaiting_reconciliation')
           );
        get diagnostics v_changed = row_count;
        if v_changed <> 1 then
            raise exception 'webshop email domain claim lost its compare-and-set'
                using errcode='40001';
        end if;

        operation_id := v_inserted_id;
        workshop_id := v_domain.workshop_id;
        email_domain_id := v_domain.id;
        return next;
    end loop;

    update control.periodic_admission_cursors
       set after_id=v_after_id,updated_at=clock_timestamp()
     where workflow='webshop-email-domain';
end
$_$;

CREATE FUNCTION control.advance_webshop_domain_provider_deletion(p_operation_id uuid, p_operation_attempt integer, p_lease_owner text, p_workshop_id uuid, p_domain_id uuid, p_provider_ref text, p_hostname text, p_action text) RETURNS TABLE(deletion_state text, observation_count integer, delete_dispatch_count integer, dispatch_authorized boolean)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'control'
    AS $$
declare
    v_attempt control.webshop_domain_provider_deletion_attempts%rowtype;
    v_dispatch_authorized boolean := false;
begin
    if p_action not in ('begin','observe_present','observe_absent','dispatch_delete') then
        raise exception 'invalid provider deletion action' using errcode='22023';
    end if;
    if p_operation_attempt < 1 or p_lease_owner is null or btrim(p_lease_owner) = '' then
        raise exception 'invalid provider deletion lease tuple' using errcode='22023';
    end if;
    if p_provider_ref is null or p_provider_ref = '' or length(p_provider_ref) > 128
       or p_hostname is null or p_hostname <> lower(p_hostname)
       or length(p_hostname) > 253 then
        raise exception 'invalid provider deletion identity' using errcode='22023';
    end if;

    -- Global operation row precedes the workshop-owned domain and intent row.
    perform 1 from control.operations operation
    where operation.id=p_operation_id and operation.workshop_id=p_workshop_id
      and operation.kind='webshop-domain.reconcile' and operation.state='in_flight'
      and operation.attempt=p_operation_attempt and operation.leased_by=p_lease_owner
      and operation.lease_expires_at>now()
    for update;
    if not found then
        raise exception 'provider deletion operation lease is not current'
            using errcode='40001';
    end if;

    perform 1 from control.webshop_domains domain
    where domain.id=p_domain_id and domain.workshop_id=p_workshop_id
      and domain.operation_id=p_operation_id and domain.desired_state='disconnected'
      and domain.state in ('disconnecting','action_required')
      and domain.provider_ref=p_provider_ref and domain.hostname=p_hostname
    for update;
    if not found then
        raise exception 'provider deletion domain authority is not current'
            using errcode='40001';
    end if;

    insert into control.webshop_domain_provider_deletion_attempts(
        domain_id,provider_ref,workshop_id,hostname,operation_id,operation_attempt
    ) values (p_domain_id,p_provider_ref,p_workshop_id,p_hostname,
              p_operation_id,p_operation_attempt)
    on conflict (domain_id,provider_ref) do update
      set operation_id=excluded.operation_id,operation_attempt=excluded.operation_attempt,
          updated_at=now()
      where webshop_domain_provider_deletion_attempts.workshop_id=excluded.workshop_id
        and webshop_domain_provider_deletion_attempts.hostname=excluded.hostname;

    select * into strict v_attempt
    from control.webshop_domain_provider_deletion_attempts attempt
    where attempt.domain_id=p_domain_id and attempt.provider_ref=p_provider_ref
    for update;
    if v_attempt.workshop_id<>p_workshop_id or v_attempt.hostname<>p_hostname
       or v_attempt.operation_id<>p_operation_id
       or v_attempt.operation_attempt<>p_operation_attempt then
        raise exception 'provider deletion intent identity mismatch' using errcode='22023';
    end if;

    if p_action = 'begin' and v_attempt.state <> 'absence_confirmed'
       and v_attempt.observation_count >= 8 then
        update control.webshop_domain_provider_deletion_attempts attempt
        set state='budget_exhausted',updated_at=now()
        where attempt.domain_id=p_domain_id and attempt.provider_ref=p_provider_ref;
    end if;

    if p_action in ('observe_present','observe_absent') then
        if v_attempt.state = 'absence_confirmed' then
            null;
        elsif p_action = 'observe_absent' then
            update control.webshop_domain_provider_deletion_attempts attempt
            set state='absence_confirmed',
                observation_count=least(attempt.observation_count+1,8),
                last_observation='absent',last_observation_operation_id=p_operation_id,
                last_observation_attempt=p_operation_attempt,
                updated_at=now()
            where attempt.domain_id=p_domain_id and attempt.provider_ref=p_provider_ref;
        elsif v_attempt.state = 'budget_exhausted' or v_attempt.observation_count >= 8 then
            update control.webshop_domain_provider_deletion_attempts attempt
            set state='budget_exhausted',updated_at=now()
            where attempt.domain_id=p_domain_id and attempt.provider_ref=p_provider_ref;
        else
            update control.webshop_domain_provider_deletion_attempts attempt
            set state=case when attempt.last_dispatch_operation_id=p_operation_id
                                      and attempt.last_dispatch_attempt=p_operation_attempt
                           then 'delete_dispatched' else 'observed_present' end,
                observation_count=attempt.observation_count+1,
                last_observation='present',last_observation_operation_id=p_operation_id,
                last_observation_attempt=p_operation_attempt,
                updated_at=now()
            where attempt.domain_id=p_domain_id and attempt.provider_ref=p_provider_ref;
        end if;
    elsif p_action = 'dispatch_delete' then
        if v_attempt.delete_dispatch_count >= 4 then
            update control.webshop_domain_provider_deletion_attempts attempt
            set state='budget_exhausted',updated_at=now()
            where attempt.domain_id=p_domain_id and attempt.provider_ref=p_provider_ref;
        elsif v_attempt.state='observed_present'
          and v_attempt.last_observation='present'
          and v_attempt.last_observation_operation_id=p_operation_id
          and v_attempt.last_observation_attempt=p_operation_attempt
          and (v_attempt.last_dispatch_operation_id is distinct from p_operation_id
               or v_attempt.last_dispatch_attempt is distinct from p_operation_attempt) then
            update control.webshop_domain_provider_deletion_attempts attempt
            set state='delete_dispatched',
                delete_dispatch_count=attempt.delete_dispatch_count+1,
                last_dispatch_operation_id=p_operation_id,
                last_dispatch_attempt=p_operation_attempt,updated_at=now()
            where attempt.domain_id=p_domain_id and attempt.provider_ref=p_provider_ref;
            v_dispatch_authorized := true;
        end if;
    end if;

    return query
    select attempt.state,attempt.observation_count,attempt.delete_dispatch_count,
           v_dispatch_authorized
    from control.webshop_domain_provider_deletion_attempts attempt
    where attempt.domain_id=p_domain_id and attempt.provider_ref=p_provider_ref;
end
$$;

CREATE FUNCTION control.assert_last_owner() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
declare target uuid := coalesce(old.workshop_id, new.workshop_id);
begin
    if not exists (
        select 1 from control.memberships
        where workshop_id = target and role = 'owner' and status = 'active'
    ) then
        raise exception 'workshop would have no active owner' using errcode = '23514';
    end if;
    return null;
end $$;

CREATE FUNCTION control.claim_privacy_export_cleanup(p_lease_owner text) RETURNS TABLE(lease_token uuid, fence_token bigint)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'control'
    AS $$
begin
    if p_lease_owner is null or btrim(p_lease_owner) = '' or length(p_lease_owner) > 255 then
        raise exception 'invalid privacy export cleanup lease owner' using errcode = '22023';
    end if;

    return query
    update control.privacy_export_cleanup_lease cleanup
       set lease_owner = p_lease_owner,
           lease_token = gen_random_uuid(),
           lease_expires_at = now() + interval '2 minutes',
           fence_token = cleanup.fence_token + 1,
           updated_at = now()
     where cleanup.singleton
       and (cleanup.lease_expires_at is null or cleanup.lease_expires_at <= now())
    returning cleanup.lease_token, cleanup.fence_token;
end
$$;

CREATE FUNCTION control.claim_webshop_domain(p_domain_id uuid, p_workshop_id uuid, p_hostname text, p_verification_name text, p_verification_value text, p_routing_target text, p_created_by uuid) RETURNS TABLE(outcome text, domain_id uuid, domain_version bigint)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'control'
    AS $$
begin
    if control.current_workshop_id() is distinct from p_workshop_id then
        raise exception 'webshop domain claim requires the current workshop capability'
            using errcode = '42501';
    end if;
    if not exists (
        select 1
          from control.memberships membership
         where membership.workshop_id = p_workshop_id
           and membership.user_id = p_created_by
           and membership.status = 'active'
           and membership.role in ('owner', 'studio_manager')
    ) then
        raise exception 'webshop domain claim requires an active manager'
            using errcode = '42501';
    end if;

    begin
        insert into control.webshop_domains(
            id, workshop_id, hostname, verification_name,
            verification_value, routing_target, created_by
        ) values (
            p_domain_id, p_workshop_id, p_hostname, p_verification_name,
            p_verification_value, p_routing_target, p_created_by
        ) returning id, version into domain_id, domain_version;
    exception
        when unique_violation then
            return query select 'conflict', null::uuid, null::bigint;
            return;
    end;

    return query select 'created', domain_id, domain_version;
end
$$;

CREATE FUNCTION control.consume_data_subject_export(p_export_id uuid, p_subject_user_id uuid) RETURNS TABLE(export_id uuid, encryption_key_ref text, storage_ref text, nonce bytea, ciphertext bytea, manifest_digest text, content_type text, filename text, plaintext_size bigint)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'control'
    AS $$
declare selected record;
begin
    select e.id as export_id,e.encryption_key_ref,e.storage_ref,e.nonce,e.ciphertext,
           e.manifest_digest,e.content_type,e.filename,e.plaintext_size,e.expires_at
      into selected
      from control.data_subject_exports e
      join control.data_subject_requests r on r.id=e.data_subject_request_id
     where e.id=p_export_id and r.subject_user_id=p_subject_user_id and e.state='ready'
       for update of e;
    if not found then return; end if;
    if selected.expires_at<=now() then
        update control.data_subject_exports e
           set state='expired',nonce=null,ciphertext=null
         where e.id=p_export_id;
        return;
    end if;
    update control.data_subject_exports e
       set state='consumed',consumed_at=now(),nonce=null,ciphertext=null
     where e.id=p_export_id;
    return query select selected.export_id,selected.encryption_key_ref,
        selected.storage_ref,selected.nonce,selected.ciphertext,selected.manifest_digest,
        selected.content_type,selected.filename,selected.plaintext_size;
end $$;

CREATE FUNCTION control.current_workshop_id() RETURNS uuid
    LANGUAGE plpgsql STABLE
    SET search_path TO 'pg_catalog', 'control'
    AS $$
declare
    configured text;
begin
    configured := nullif(current_setting('control.workshop_id', true), '');
    if configured is null then
        return null;
    end if;
    begin
        return configured::uuid;
    exception
        when invalid_text_representation then return null;
    end;
end
$$;

CREATE FUNCTION control.discover_due_backup_memberships(p_limit integer) RETURNS TABLE(workshop_id uuid, database_id uuid, owner_user_id uuid)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'control'
    AS $$
begin
    if p_limit < 1 or p_limit > 100 then
        raise exception using
            errcode = '22023',
            message = 'backup membership discovery limit is invalid';
    end if;
    return query
    select database.workshop_id, database.id, owner_membership.user_id
      from control.odoo_databases database
      join lateral (
          select membership.user_id
            from control.memberships membership
           where membership.workshop_id = database.workshop_id
             and membership.role = 'owner'
             and membership.status = 'active'
           order by membership.user_id
           limit 1
      ) owner_membership on true
     where database.kind = 'primary'
       and database.state = 'ready'
       and database.deleted_at is null
       and not exists (
           select 1 from control.workshop_recovery_points recovery
            where recovery.workshop_id = database.workshop_id
              and recovery.kind = 'backup'
              and recovery.created_at > now() - interval '24 hours'
              and recovery.state in ('queued', 'creating', 'ready')
       )
     order by database.workshop_id, database.id
     limit p_limit;
end
$$;

CREATE FUNCTION control.enforce_subject_processing_hold() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'control'
    AS $$
begin
    if coalesce(new.target_user_id,new.requested_by) is not null and new.kind not in ('privacy.retention','privacy.data_subject_request')
       and exists(select 1 from processing_holds h where h.subject_user_id=coalesce(new.target_user_id,new.requested_by) and h.active and (h.workshop_id is null or h.workshop_id is not distinct from new.workshop_id))
    then raise exception 'processing is restricted for this data subject' using errcode='42501'; end if;
    return new;
end $$;

CREATE FUNCTION control.erasure_lookup_available(target uuid) RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'control'
    AS $$
    select exists(select 1 from erasure_subject_lookups where tombstone_id=target)
$$;

CREATE FUNCTION control.insert_initial_workshop_owner(p_command_id uuid, p_workshop_id uuid, p_user_id uuid) RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'control'
    AS $$
declare
    v_epoch integer;
begin
    if not exists (
        select 1
          from control.commands command
          join control.workshops workshop on workshop.id = p_workshop_id
         where command.id = p_command_id
           and command.actor_user_id = p_user_id
           and command.scope = 'platform:workshops'
           and command.command_kind = 'workshop.create'
           and command.state = 'admitted'
           and workshop.status = 'provisioning'
           and not exists (
               select 1 from control.memberships existing
                where existing.workshop_id = workshop.id
           )
    ) then
        raise exception using
            errcode = '42501',
            message = 'initial workshop owner capability rejected';
    end if;

    insert into control.memberships(workshop_id, user_id, role)
    values (p_workshop_id, p_user_id, 'owner')
    returning authority_epoch into v_epoch;
    return v_epoch;
end
$$;

CREATE FUNCTION control.insert_platform_deletion_recovery_point(p_recovery_id uuid, p_workshop_id uuid, p_database_id uuid, p_operation_id uuid) RETURNS uuid
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'control'
    AS $$
declare
    v_requested_by uuid;
    v_documents_enabled boolean;
begin
    select operation.requested_by
      into v_requested_by
      from control.operations operation
     where operation.id = p_operation_id
       and operation.kind = 'tenant.lifecycle'
       and operation.queue = 'tenant-lifecycle'
       and operation.workshop_id = p_workshop_id
       and operation.requested_by is not null
       and operation.state = 'pending'
       and operation.payload->>'action' = 'delete'
       and operation.payload->>'database_id' = p_database_id::text
       and operation.payload->>'recovery_point_id' = p_recovery_id::text
       and (select count(*) from jsonb_object_keys(operation.payload)) = 3
     for update;
    if not found then
        raise exception using
            errcode = '23514',
            message = 'platform deletion recovery capability rejected';
    end if;

    if not exists (
        select 1
          from control.odoo_databases database
         where database.id = p_database_id
           and database.workshop_id = p_workshop_id
           and database.kind = 'primary'
           and database.deleted_at is null
    ) then
        raise exception using
            errcode = '23514',
            message = 'platform deletion recovery database rejected';
    end if;

    select exists (
        select 1
          from control.workshop_modules module
         where module.workshop_id = p_workshop_id
           and module.module_key = 'documents'
           and module.state = 'enabled'
    ) into v_documents_enabled;

    insert into control.workshop_recovery_points(
        id, workshop_id, database_id, operation_id, kind, label,
        requested_by, component_scope, format_version
    ) values (
        p_recovery_id, p_workshop_id, p_database_id, p_operation_id,
        'backup', 'Final pre-deletion backup', v_requested_by,
        case when v_documents_enabled
             then array['odoo','paperless']::text[]
             else array['odoo']::text[]
        end,
        'mb-workshop-recovery-v2'
    );
    return p_recovery_id;
end
$$;

CREATE FUNCTION control.legal_hold_applies(p_dataset_key text, p_workshop_id uuid, p_subject_ids uuid[]) RETURNS boolean
    LANGUAGE sql STABLE
    SET search_path TO 'pg_catalog', 'control'
    AS $$
    select exists(
        select 1 from legal_holds h
        where h.released_at is null and h.expires_at>now()
          and ((h.scope->'datasets') ? p_dataset_key or (h.scope->'datasets') ? '*')
          and (
              coalesce(jsonb_array_length(h.scope->'workshop_ids'),0)=0
              or h.scope @> jsonb_build_object('workshop_ids',jsonb_build_array(p_workshop_id))
          )
          and (
              coalesce(jsonb_array_length(h.scope->'subject_user_ids'),0)=0
              or exists(
                  select 1 from unnest(coalesce(p_subject_ids,'{}'::uuid[])) as subject(subject_id)
                  where h.scope @> jsonb_build_object('subject_user_ids',jsonb_build_array(subject.subject_id))
              )
          )
    )
$$;

CREATE FUNCTION control.lock_active_capability_registry() RETURNS integer
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'control'
    AS $$
 select version from control.capability_registry_versions where active for share;
$$;

CREATE FUNCTION control.lock_live_invitation(p_invitation_id uuid, p_token_generation integer) RETURNS TABLE(invitation_id uuid, workshop_id uuid, email text, role text, locale text, expires_at timestamp with time zone, workshop_display_name text)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'control'
    AS $$
begin
    return query
    select invitation.id,
           invitation.workshop_id,
           invitation.email,
           invitation.role,
           invitation.locale,
           invitation.expires_at,
           workshop.display_name
      from control.invitations invitation
      join control.workshops workshop on workshop.id = invitation.workshop_id
     where invitation.id = p_invitation_id
       and invitation.token_generation = p_token_generation
       and invitation.accepted_at is null
       and invitation.revoked_at is null
       and invitation.expires_at > now()
     for update of invitation;
end
$$;

CREATE FUNCTION control.maintain_retention_sequence() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'control'
    AS $$
begin
 if tg_op='INSERT' then new.retention_sequence:=nextval(tg_argv[0]::regclass); return new; end if;
 if new.retention_sequence is distinct from old.retention_sequence then
  raise exception 'retention sequence is immutable' using errcode='23514';
 end if; return new;
end$$;

CREATE FUNCTION control.mark_privacy_export_artifact_purged(p_export_id uuid, p_storage_ref text, p_lease_owner text, p_lease_token uuid, p_fence_token bigint) RETURNS boolean
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'control'
    AS $$
    update control.data_subject_exports export
       set storage_ref = concat('purged:', export.storage_ref)
     where export.id = p_export_id
       and export.state in ('consumed', 'expired', 'revoked')
       and export.storage_ref = p_storage_ref
       and p_storage_ref like 'file:%.aead'
       and exists (
           select 1
             from control.privacy_export_cleanup_lease cleanup
            where cleanup.singleton
              and cleanup.lease_owner = p_lease_owner
              and cleanup.lease_token = p_lease_token
              and cleanup.fence_token = p_fence_token
              and cleanup.lease_expires_at > now()
       )
    returning true
$$;

CREATE FUNCTION control.purge_expired_data_subject_exports() RETURNS bigint
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'control'
    AS $$
declare affected bigint;
begin
    update control.data_subject_exports
       set state='expired',nonce=null,ciphertext=null
     where state='ready' and expires_at<=now();
    get diagnostics affected=row_count;
    return affected;
end $$;

CREATE FUNCTION control.read_managed_invitation(p_invitation_id uuid, p_user_id uuid) RETURNS TABLE(invitation_id uuid, workshop_id uuid, email text, role text, locale text, expires_at timestamp with time zone)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'control'
    AS $$
    select invitation.id,
           invitation.workshop_id,
           invitation.email,
           invitation.role,
           invitation.locale,
           invitation.expires_at
      from control.invitations invitation
      join control.memberships membership
        on membership.workshop_id = invitation.workshop_id
       and membership.user_id = p_user_id
       and membership.status = 'active'
       and membership.role in ('owner', 'studio_manager')
     where invitation.id = p_invitation_id
       and invitation.accepted_at is null
       and invitation.revoked_at is null;
$$;

CREATE FUNCTION control.read_privacy_subject_workshops(p_request_id uuid, p_operation_id uuid, p_operation_attempt integer, p_lease_owner text, p_limit integer) RETURNS TABLE(workshop_id uuid)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'control'
    AS $$
begin
    if p_limit < 1 or p_limit > 501
       or not exists (
           select 1
             from control.operations operation
             join control.data_subject_requests request
               on request.id = p_request_id
              and request.operation_id = operation.id
              and request.subject_user_id = operation.target_user_id
            where operation.id = p_operation_id
              and operation.kind = 'privacy.data_subject_request'
              and operation.queue = 'privacy-operations'
              and operation.workshop_id is null
              and operation.state = 'in_flight'
              and operation.attempt = p_operation_attempt
              and operation.leased_by = p_lease_owner
              and operation.lease_expires_at > now()
              and operation.payload->>'request_id' = p_request_id::text
              and request.status in ('approved', 'executing')
              and coalesce(jsonb_array_length(request.scope->'workshop_ids'), 0) = 0
       ) then
        raise exception using
            errcode = '42501',
            message = 'privacy subject workshop capability rejected';
    end if;

    return query
    select membership.workshop_id
      from control.memberships membership
      join control.data_subject_requests request
        on request.id = p_request_id
       and request.subject_user_id = membership.user_id
     order by membership.workshop_id
     limit p_limit;
end
$$;

CREATE FUNCTION control.record_transactional_outbox_delivery_event(p_event_id uuid, p_outbox_id uuid, p_provider_message_id uuid, p_sns_message_id uuid, p_provider_domain_id uuid, p_event_type text, p_occurred_at timestamp with time zone) RETURNS text
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'control'
    AS $$
declare
    v_outbox control.outbox%rowtype;
    v_existing control.email_delivery_events%rowtype;
    v_inserted uuid;
    v_delivery_state text;
    v_suppression_reason text;
begin
    v_delivery_state := case p_event_type
        when 'email_queued' then 'submitted'
        when 'email_deferred' then 'deferred'
        when 'email_delivered' then 'delivered'
        when 'email_dropped' then 'bounced'
        when 'email_mailbox_not_found' then 'bounced'
        when 'email_spam' then 'complained'
        when 'email_blocklisted' then 'suppressed'
        else null
    end;
    v_suppression_reason := case p_event_type
        when 'email_dropped' then 'dropped'
        when 'email_spam' then 'spam'
        when 'email_mailbox_not_found' then 'mailbox_not_found'
        when 'email_blocklisted' then 'blocklisted'
        else null
    end;
    if v_delivery_state is null then
        raise exception using
            errcode = '22023',
            message = 'mail delivery event type is invalid';
    end if;

    select outbox.* into v_outbox
      from control.outbox outbox
     where outbox.id = p_outbox_id
       and outbox.kind = 'odoo_transactional'
       and (outbox.provider_message_id is null
            or outbox.provider_message_id = p_provider_message_id)
       and (outbox.provider_domain_id is null
            or outbox.provider_domain_id = p_provider_domain_id)
     for update;
    if not found then
        return 'ignored';
    end if;

    insert into control.email_delivery_events(
        event_id,
        outbox_id,
        workshop_id,
        provider_message_id,
        sns_message_id,
        event_type,
        occurred_at
    ) values (
        p_event_id,
        p_outbox_id,
        v_outbox.workshop_id,
        p_provider_message_id,
        p_sns_message_id,
        p_event_type,
        p_occurred_at
    )
    on conflict(event_id) do nothing
    returning event_id into v_inserted;

    if v_inserted is null then
        select event.* into v_existing
          from control.email_delivery_events event
         where event.event_id = p_event_id;
        if v_existing.outbox_id is distinct from p_outbox_id
           or v_existing.workshop_id is distinct from v_outbox.workshop_id
           or v_existing.provider_message_id is distinct from p_provider_message_id
           or v_existing.sns_message_id is distinct from p_sns_message_id
           or v_existing.event_type is distinct from p_event_type
           or v_existing.occurred_at is distinct from p_occurred_at then
            return 'conflict';
        end if;
        return 'replayed';
    end if;

    update control.outbox outbox
       set delivery_state = v_delivery_state,
           last_event_at = p_occurred_at,
           provider_message_id = coalesce(outbox.provider_message_id, p_provider_message_id),
           provider_domain_id = coalesce(outbox.provider_domain_id, p_provider_domain_id),
           state = case when outbox.state = 'sending' then 'sent' else outbox.state end,
           sent_at = case
               when outbox.state = 'sending' then coalesce(outbox.sent_at, now())
               else outbox.sent_at
           end
     where outbox.id = p_outbox_id
       and (outbox.last_event_at is null or outbox.last_event_at <= p_occurred_at);

    if p_event_type = 'email_delivered' then
        update control.webshop_email_domains domain
           set test_delivered_at = coalesce(domain.test_delivered_at, p_occurred_at),
               updated_at = now(),
               version = domain.version + 1
         where domain.test_outbox_id = p_outbox_id
           and domain.workshop_id = v_outbox.workshop_id
           and domain.desired_state = 'active';
    end if;

    if v_suppression_reason is not null then
        insert into control.email_suppressions(
            workshop_id,
            recipient,
            reason,
            source_event_id
        ) values (
            v_outbox.workshop_id,
            v_outbox.recipient,
            v_suppression_reason,
            p_event_id
        )
        on conflict(workshop_id, recipient) do update set
            reason = excluded.reason,
            source_event_id = excluded.source_event_id,
            updated_at = now();
    end if;

    return 'created';
end
$$;

CREATE FUNCTION control.reject_audit_mutation() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'control'
    AS $$
begin
    raise exception 'audit events are append-only' using errcode = '42501';
end
$$;

CREATE FUNCTION control.release_privacy_export_cleanup(p_lease_owner text, p_lease_token uuid, p_fence_token bigint) RETURNS boolean
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'control'
    AS $$
    update control.privacy_export_cleanup_lease cleanup
       set lease_owner = null,
           lease_token = null,
           lease_expires_at = null,
           updated_at = now()
     where cleanup.singleton
       and cleanup.lease_owner = p_lease_owner
       and cleanup.lease_token = p_lease_token
       and cleanup.fence_token = p_fence_token
       and cleanup.lease_expires_at > now()
    returning true
$$;

CREATE FUNCTION control.renew_privacy_export_cleanup(p_lease_owner text, p_lease_token uuid, p_fence_token bigint) RETURNS boolean
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'control'
    AS $$
    update control.privacy_export_cleanup_lease cleanup
       set lease_expires_at = now() + interval '2 minutes',
           updated_at = now()
     where cleanup.singleton
       and cleanup.lease_owner = p_lease_owner
       and cleanup.lease_token = p_lease_token
       and cleanup.fence_token = p_fence_token
       and cleanup.lease_expires_at > now()
    returning true
$$;

CREATE FUNCTION control.require_technical_admin() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'control'
    AS $$
begin
    if not exists(select 1 from platform_role_assignments where role='technical_admin' and revoked_at is null)
    then raise exception 'at least one technical administrator is required' using errcode='23514'; end if;
    return null;
end $$;

CREATE FUNCTION control.run_privacy_retention_batch(p_run_id uuid, p_operation_id uuid, p_operation_attempt integer, p_lease_owner text, p_batch_limit integer) RETURNS TABLE(outcome text, phase text, considered integer, affected integer, held integer)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'control'
    AS $_$
declare
 op control.operations%rowtype; r control.retention_runs%rowtype; ps text; pol jsonb;
 days_i integer; days_m integer; days_o integer; c record; n integer:=0; changed integer:=0; held_n integer:=0;
 rows_n bigint; last_seq bigint; is_held boolean; next_phase text; held_sets text[];
begin
 if p_run_id is null or p_operation_id is null or p_operation_attempt<1 or p_lease_owner is null
    or btrim(p_lease_owner)='' or length(p_lease_owner)>255 or p_batch_limit<1 or p_batch_limit>200 then
  raise exception 'invalid privacy retention batch identity' using errcode='22023'; end if;

 -- Lock the run before the initial table barrier, avoiding inversion with operation heartbeats.
 select x.* into r from control.retention_runs x where x.id=p_run_id and x.operation_id=p_operation_id for update;
 if not found then raise exception 'privacy retention run is not bound to the operation' using errcode='23503'; end if;
 if r.state in('queued','running') and r.policy_version is not null then
  select x.status,x.policy into ps,pol from control.retention_policy_versions x where x.version=r.policy_version for share;
  if not found then raise exception 'privacy retention policy is absent' using errcode='23503'; end if;
  if coalesce(pol#>>'{datasets,invitations,duration_days}','')!~'^[0-9]{1,5}$'
     or coalesce(pol#>>'{datasets,mail-delivery,duration_days}','')!~'^[0-9]{1,5}$'
     or coalesce(pol#>>'{datasets,operations,duration_days}','')!~'^[0-9]{1,5}$' then
   raise exception 'privacy retention policy durations are invalid' using errcode='23514'; end if;
  days_i:=(pol#>>'{datasets,invitations,duration_days}')::integer;
  days_m:=(pol#>>'{datasets,mail-delivery,duration_days}')::integer;
  days_o:=(pol#>>'{datasets,operations,duration_days}')::integer;
  if days_i>36500 or days_m>36500 or days_o>36500 then raise exception 'privacy retention policy duration exceeds bound' using errcode='23514'; end if;
 end if;
 -- SHARE waits out pre-existing writers and blocks later inserts until all three marks are frozen.
 if r.state in('queued','running') and r.policy_version is not null and (r.dry_run or ps='approved') and r.cutoff_at is null then
  lock table control.invitations,control.outbox,control.operations in share mode;
 end if;
 select x.* into op from control.operations x where x.id=p_operation_id and x.kind='privacy.retention'
  and x.queue='privacy-operations' and x.state='in_flight' and x.attempt=p_operation_attempt
  and x.leased_by=p_lease_owner and x.lease_expires_at>clock_timestamp()
  and x.payload->>'retention_run_id'=p_run_id::text for update;
 if not found then raise exception 'privacy retention operation lease is not current' using errcode='40001'; end if;
 if r.state='completed' then return query select 'complete','complete',0,0,0; return;
 elsif r.state='blocked_approval' then return query select 'blocked','complete',0,0,0; return;
 elsif r.state='failed' then return query select 'failed','complete',0,0,0; return;
 elsif r.state not in('queued','running') then raise exception 'privacy retention run state is invalid' using errcode='23514'; end if;
 if r.policy_version is null then
  update control.retention_runs set state='blocked_approval',retention_phase='complete',completed_at=now(),
   evidence=jsonb_build_object('reason','retention_policy_approval_required') where id=p_run_id;
  return query select 'blocked','complete',0,0,0; return;
 end if;
 if not r.dry_run and ps<>'approved' then
  update control.retention_runs set state='blocked_approval',retention_phase='complete',completed_at=now(),
   evidence=jsonb_build_object('reason','retention_policy_not_approved') where id=p_run_id;
  return query select 'blocked','complete',0,0,0; return;
 end if;
 if r.cutoff_at is null then
  update control.retention_runs x set state='running',started_at=coalesce(x.started_at,now()),cutoff_at=clock_timestamp(),
   invitation_high_water=coalesce((select max(retention_sequence) from control.invitations),0),
   mail_high_water=coalesce((select max(retention_sequence) from control.outbox),0),
   operation_high_water=coalesce((select max(retention_sequence) from control.operations),0)
   where x.id=p_run_id returning x.* into r;
 else update control.retention_runs x set state='running',started_at=coalesce(x.started_at,now()) where x.id=p_run_id returning x.* into r;
 end if;

 if r.retention_phase='invitations' then
  for c in select x.id,x.workshop_id,x.invited_by,x.accepted_user_id,x.retention_sequence from control.invitations x
   where x.retention_sequence>r.invitation_cursor and x.retention_sequence<=r.invitation_high_water
    and coalesce(x.accepted_at,x.revoked_at,x.expires_at)<r.cutoff_at-(days_i::bigint*interval '1 day')
   order by x.retention_sequence limit p_batch_limit for update loop
   n:=n+1; last_seq:=c.retention_sequence; is_held:=control.legal_hold_applies('invitations',c.workshop_id,array[c.invited_by,c.accepted_user_id]::uuid[]);
   if is_held then held_n:=held_n+1; elsif not r.dry_run then
    update control.invitations set email=concat('retained-invitation-',id,'@invalid'),idempotency_key=concat('retained:',id) where id=c.id;
    get diagnostics rows_n=row_count; if rows_n<>1 then raise exception 'privacy invitation target lost' using errcode='40001'; end if; changed:=changed+1;
   end if;
  end loop;
  next_phase:=case when n<p_batch_limit then 'mail-delivery' else 'invitations' end;
  update control.retention_runs x set retention_phase=next_phase,invitation_cursor=coalesce(last_seq,x.invitation_cursor),
   invitation_candidates=x.invitation_candidates+n,invitation_held=x.invitation_held+held_n,
   invitation_anonymized=x.invitation_anonymized+changed where x.id=p_run_id returning x.* into r;
 elsif r.retention_phase='mail-delivery' then
  for c in select x.id,x.workshop_id,i.invited_by,i.accepted_user_id,x.retention_sequence from control.outbox x
   left join control.invitations i on i.id=x.invitation_id where x.retention_sequence>r.mail_cursor and x.retention_sequence<=r.mail_high_water
    and x.state in('sent','dead_letter') and coalesce(x.sent_at,x.created_at)<r.cutoff_at-(days_m::bigint*interval '1 day')
   order by x.retention_sequence limit p_batch_limit for update of x loop
   n:=n+1; last_seq:=c.retention_sequence; is_held:=control.legal_hold_applies('mail-delivery',c.workshop_id,array[c.invited_by,c.accepted_user_id]::uuid[]);
   if is_held then held_n:=held_n+1; elsif not r.dry_run then delete from control.outbox where id=c.id;
    get diagnostics rows_n=row_count; if rows_n<>1 then raise exception 'privacy outbox target lost' using errcode='40001'; end if; changed:=changed+1; end if;
  end loop;
  next_phase:=case when n<p_batch_limit then 'operations' else 'mail-delivery' end;
  update control.retention_runs x set retention_phase=next_phase,mail_cursor=coalesce(last_seq,x.mail_cursor),
   mail_candidates=x.mail_candidates+n,mail_held=x.mail_held+held_n,mail_deleted=x.mail_deleted+changed where x.id=p_run_id returning x.* into r;
 elsif r.retention_phase='operations' then
  for c in select x.id,x.workshop_id,x.requested_by,x.target_user_id,x.retention_sequence from control.operations x
   where x.retention_sequence>r.operation_cursor and x.retention_sequence<=r.operation_high_water and x.state in('succeeded','dead_letter')
    and x.kind not like 'privacy.%' and coalesce(x.finished_at,x.created_at)<r.cutoff_at-(days_o::bigint*interval '1 day')
   order by x.retention_sequence limit p_batch_limit for update loop
   n:=n+1; last_seq:=c.retention_sequence; is_held:=control.legal_hold_applies('operations',c.workshop_id,array[c.requested_by,c.target_user_id]::uuid[]);
   if is_held then held_n:=held_n+1; elsif not r.dry_run then update control.operations set payload='{"redacted":true}',checkpoint=null where id=c.id;
    get diagnostics rows_n=row_count; if rows_n<>1 then raise exception 'privacy operation target lost' using errcode='40001'; end if; changed:=changed+1; end if;
  end loop;
  next_phase:=case when n<p_batch_limit then 'complete' else 'operations' end;
  update control.retention_runs x set retention_phase=next_phase,operation_cursor=coalesce(last_seq,x.operation_cursor),
   operation_candidates=x.operation_candidates+n,operation_held=x.operation_held+held_n,
   operation_redacted=x.operation_redacted+changed where x.id=p_run_id returning x.* into r;
 else raise exception 'privacy retention phase is invalid' using errcode='23514'; end if;
 if op.lease_expires_at<=clock_timestamp() then raise exception 'privacy retention lease expired during batch' using errcode='40001'; end if;
 if r.retention_phase='complete' then
  held_sets:=array_remove(array[case when r.invitation_held>0 then 'invitations' end,case when r.mail_held>0 then 'mail-delivery' end,case when r.operation_held>0 then 'operations' end]::text[],null);
  update control.retention_runs x set state='completed',completed_at=now(),evidence=jsonb_build_object(
   'policy_version',x.policy_version,'dry_run',x.dry_run,'cutoff_at',x.cutoff_at,
   'candidates',jsonb_build_object('invitations',x.invitation_candidates,'mail_delivery',x.mail_candidates,'operation_details',x.operation_candidates),
   'held',jsonb_build_object('invitations',x.invitation_held,'mail_delivery',x.mail_held,'operation_details',x.operation_held),
   'held_datasets',to_jsonb(held_sets),'anonymized_invitation_count',x.invitation_anonymized,
   'deleted_count',x.mail_deleted,'redacted_operation_count',x.operation_redacted,'batch_limit',p_batch_limit) where x.id=p_run_id;
  return query select 'complete','complete',n,changed,held_n;
 end if;
 return query select 'more',r.retention_phase,n,changed,held_n;
end$_$;

CREATE FUNCTION control.set_privacy_incident_deadline() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'control'
    AS $$
begin
    new.authority_deadline_at=case when new.controller_awareness_at is null then null else new.controller_awareness_at+interval '72 hours' end;
    return new;
end $$;

CREATE FUNCTION control.validate_data_subject_request_transition() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'control'
    AS $$
begin
    if new.subject_user_id<>old.subject_user_id or new.request_type<>old.request_type or new.scope<>old.scope or new.requested_at<>old.requested_at or new.due_at<>old.due_at
    then raise exception 'data-subject request identity and scope are immutable' using errcode='55000'; end if;
    if new.status<>old.status and not (
        (old.status='received' and new.status in ('identity_verification','controller_review','cancelled')) or
        (old.status='identity_verification' and new.status in ('controller_review','refused','cancelled')) or
        (old.status='controller_review' and new.status in ('approved','refused','cancelled')) or
        (old.status='approved' and new.status='executing') or
        (old.status='executing' and new.status in ('completed','refused'))
    ) then raise exception 'invalid data-subject request transition % -> %',old.status,new.status using errcode='23514'; end if;
    if new.version<>old.version+1 then raise exception 'data-subject request version must increment exactly once' using errcode='40001'; end if;
    new.updated_at=now(); return new;
end $$;

CREATE FUNCTION control.validate_legal_hold_update() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'control'
    AS $$
begin
    if new.id<>old.id or new.scope<>old.scope or new.reason_code<>old.reason_code
       or new.approval_ref<>old.approval_ref or new.imposed_by<>old.imposed_by
       or new.imposed_at<>old.imposed_at or new.expires_at<>old.expires_at
    then raise exception 'legal hold scope and authority are immutable' using errcode='55000'; end if;
    if old.released_at is not null
    then raise exception 'a released legal hold cannot be changed' using errcode='23514'; end if;
    if new.version<>old.version+1
    then raise exception 'legal hold version must increment exactly once' using errcode='40001'; end if;
    return new;
end $$;

CREATE FUNCTION control.validate_platform_role_update() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'control'
    AS $$
begin
    if new.id<>old.id or new.user_id<>old.user_id or new.role<>old.role
       or new.granted_by is distinct from old.granted_by
       or new.grant_reason_code<>old.grant_reason_code or new.granted_at<>old.granted_at
    then raise exception 'platform role grant identity is immutable' using errcode='55000'; end if;
    if old.revoked_at is not null then
        raise exception 'revoked platform role grants are immutable' using errcode='55000';
    end if;
    if new.version<>old.version+1 then
        raise exception 'platform role version must increment exactly once' using errcode='40001';
    end if;
    new.updated_at=now(); return new;
end $$;

CREATE FUNCTION control.validate_privacy_incident_update() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'control'
    AS $$
begin
    if new.id<>old.id or new.discovered_at<>old.discovered_at or new.created_by<>old.created_by
       or new.created_at<>old.created_at
    then raise exception 'privacy incident identity is immutable' using errcode='55000'; end if;
    if (case new.containment_state when 'investigating' then 1 when 'contained' then 2
           when 'eradicated' then 3 when 'monitoring' then 4 when 'closed' then 5 end
       < (case old.containment_state when 'investigating' then 1 when 'contained' then 2
           when 'eradicated' then 3 when 'monitoring' then 4 when 'closed' then 5 end)
       )
    then raise exception 'privacy incident containment cannot move backwards' using errcode='23514'; end if;
    if new.version<>old.version+1
    then raise exception 'privacy incident version must increment exactly once' using errcode='40001'; end if;
    new.updated_at=now(); return new;
end $$;

CREATE FUNCTION control.validate_privacy_platform_state() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'control'
    AS $$
begin
    if new.version<>old.version+1 then raise exception 'privacy state version must increment exactly once' using errcode='40001'; end if;
    if new.production_personal_data_allowed and not (
        exists(select 1 from retention_policy_versions where version=new.approved_retention_policy_version and status='approved')
        and exists(select 1 from processing_register_versions where version=new.approved_processing_register_version and status='approved')
        and not exists(select 1 from processor_approvals where processing_register_version=new.approved_processing_register_version and status<>'approved')
    ) then raise exception 'privacy production approvals are incomplete' using errcode='23514'; end if;
    new.updated_at=now(); return new;
end $$;

CREATE FUNCTION control.validate_processor_task_update() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'control'
    AS $$
begin
    if new.id<>old.id or new.data_subject_request_id<>old.data_subject_request_id
       or new.processor_key<>old.processor_key or new.action<>old.action
    then raise exception 'processor task identity is immutable' using errcode='55000'; end if;
    if not (
        (old.state='pending' and new.state in ('sent','acknowledged','failed','not_applicable')) or
        (old.state='sent' and new.state in ('sent','acknowledged','failed','not_applicable')) or
        (old.state='failed' and new.state in ('sent','acknowledged','not_applicable'))
    ) then raise exception 'invalid processor task transition % -> %',old.state,new.state using errcode='23514'; end if;
    if new.version<>old.version+1 then raise exception 'processor task version must increment exactly once' using errcode='40001'; end if;
    new.updated_at=now(); return new;
end $$;

CREATE FUNCTION control.validate_workshop_module_update() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'control'
    AS $$
begin
    if new.workshop_id<>old.workshop_id or new.module_key<>old.module_key then
        raise exception 'capability activation identity is immutable' using errcode='55000';
    end if;
    if new.version<>old.version+1 then
        raise exception 'capability activation version must increment exactly once' using errcode='40001';
    end if;
    if not (
        (old.state='requested' and new.state in ('requested','installing','failed')) or
        (old.state='installing' and new.state in ('installing','enabled','failed')) or
        (old.state='enabled' and new.state in ('enabled','restricting')) or
        (old.state='restricting' and new.state in ('restricting','restricted','failed','requested')) or
        (old.state in ('failed','restricted') and new.state='requested')
    ) then
        raise exception 'invalid capability activation transition % -> %',old.state,new.state using errcode='23514';
    end if;
    if new.operation_id is not distinct from old.operation_id then
        if new.registry_version<>old.registry_version
           or new.application_release_id is distinct from old.application_release_id
           or new.entitlement_version is distinct from old.entitlement_version
           or new.resolved_implementation<>old.resolved_implementation then
            raise exception 'pinned capability activation contract is immutable' using errcode='55000';
        end if;
    elsif not (
        (new.state='requested' and new.operation_id is not null) or
        (old.state='enabled' and new.state='restricting' and new.operation_id is not null
         and new.registry_version=old.registry_version
         and new.application_release_id is not distinct from old.application_release_id
         and new.entitlement_version is not distinct from old.entitlement_version
         and new.resolved_implementation=old.resolved_implementation)
    ) then
        raise exception 'operation replacement is not permitted for this transition' using errcode='55000';
    end if;
    if new.state='requested' then
        new.restriction_reason=null;
        new.restriction_evidence=null;
        new.restricted_at=null;
    end if;
    return new;
end $$;

SET default_tablespace = '';

SET default_table_access_method = heap;

CREATE TABLE control.application_releases (
    id text NOT NULL,
    source_commit text,
    published_at timestamp with time zone DEFAULT now() NOT NULL,
    status text DEFAULT 'published'::text NOT NULL,
    version bigint DEFAULT 1 NOT NULL,
    publication_idempotency_key text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    odoo_image text NOT NULL,
    capability_registry_version integer NOT NULL,
    failure text,
    activated_at timestamp with time zone,
    CONSTRAINT application_releases_id_check CHECK ((id ~ '^[a-z0-9][a-z0-9._-]{0,99}$'::text)),
    CONSTRAINT application_releases_odoo_image_check CHECK ((((length(odoo_image) >= 1) AND (length(odoo_image) <= 512)) AND (odoo_image ~ '^[A-Za-z0-9._/:@-]+$'::text))),
    CONSTRAINT application_releases_publication_idempotency_key_check CHECK ((btrim(publication_idempotency_key) <> ''::text)),
    CONSTRAINT application_releases_source_commit_check CHECK (((source_commit IS NULL) OR (source_commit ~ '^[a-f0-9]{7,64}$'::text))),
    CONSTRAINT application_releases_status_check CHECK ((status = ANY (ARRAY['published'::text, 'upgrading'::text, 'active'::text, 'retained'::text, 'failed'::text]))),
    CONSTRAINT application_releases_version_check CHECK ((version > 0))
);

CREATE TABLE control.audit_events (
    id uuid NOT NULL,
    workshop_id uuid,
    action text NOT NULL,
    target_type text,
    target_id text,
    correlation_id uuid NOT NULL,
    outcome text NOT NULL,
    detail jsonb DEFAULT '{}'::jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    actor_audit_subject_id uuid
);

CREATE TABLE control.capability_registry_entries (
    registry_version integer NOT NULL,
    capability_key text NOT NULL,
    dependencies text[] DEFAULT '{}'::text[] NOT NULL,
    odoo_modules text[] DEFAULT '{}'::text[] NOT NULL,
    service text,
    minimum_release text NOT NULL,
    enforcement_adapter text NOT NULL,
    CONSTRAINT capability_registry_entries_capability_key_check CHECK ((capability_key ~ '^[a-z0-9][a-z0-9-]{1,63}$'::text)),
    CONSTRAINT capability_registry_entries_check CHECK ((NOT (capability_key = ANY (dependencies)))),
    CONSTRAINT capability_registry_entries_check1 CHECK (((enforcement_adapter = 'odoo_modules'::text) = (cardinality(odoo_modules) > 0))),
    CONSTRAINT capability_registry_entries_check2 CHECK (((enforcement_adapter = 'paperless_service'::text) = (service = 'paperless'::text))),
    CONSTRAINT capability_registry_entries_dependencies_check CHECK ((array_position(dependencies, NULL::text) IS NULL)),
    CONSTRAINT capability_registry_entries_enforcement_adapter_check CHECK ((enforcement_adapter = ANY (ARRAY['odoo_modules'::text, 'paperless_service'::text, 'broker_provider'::text]))),
    CONSTRAINT capability_registry_entries_minimum_release_check CHECK ((btrim(minimum_release) <> ''::text)),
    CONSTRAINT capability_registry_entries_odoo_modules_check CHECK ((array_position(odoo_modules, NULL::text) IS NULL))
);

CREATE TABLE control.capability_registry_versions (
    version integer NOT NULL,
    source_digest text NOT NULL,
    activated_at timestamp with time zone DEFAULT now() NOT NULL,
    active boolean DEFAULT false NOT NULL,
    CONSTRAINT capability_registry_versions_source_digest_check CHECK ((source_digest ~ '^sha256:[0-9a-f]{64}$'::text)),
    CONSTRAINT capability_registry_versions_version_check CHECK ((version > 0))
);

CREATE TABLE control.carrier_secrets (
    id uuid NOT NULL,
    workshop_id uuid NOT NULL,
    provider text NOT NULL,
    environment text NOT NULL,
    company_id bigint NOT NULL,
    carrier_id bigint NOT NULL,
    secret_ref text NOT NULL,
    version bigint DEFAULT 1 NOT NULL,
    state text DEFAULT 'active'::text NOT NULL,
    created_by uuid NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    rotated_at timestamp with time zone,
    deleted_at timestamp with time zone,
    cleanup_pending_ref text,
    CONSTRAINT carrier_secrets_carrier_id_check CHECK ((carrier_id > 0)),
    CONSTRAINT carrier_secrets_check CHECK (((state = 'deleted'::text) = (deleted_at IS NOT NULL))),
    CONSTRAINT carrier_secrets_check1 CHECK (((state <> 'deleted'::text) OR (cleanup_pending_ref IS NULL))),
    CONSTRAINT carrier_secrets_cleanup_pending_ref_check CHECK (((cleanup_pending_ref IS NULL) OR (cleanup_pending_ref ~ '^docker/[0-9a-f-]{36}/carrier/[0-9a-f-]{36}$'::text))),
    CONSTRAINT carrier_secrets_company_id_check CHECK ((company_id > 0)),
    CONSTRAINT carrier_secrets_environment_check CHECK ((environment = ANY (ARRAY['test'::text, 'production'::text]))),
    CONSTRAINT carrier_secrets_provider_check CHECK ((provider ~ '^[a-z][a-z0-9_]{0,31}$'::text)),
    CONSTRAINT carrier_secrets_secret_ref_check CHECK ((secret_ref ~ '^docker/[0-9a-f-]{36}/carrier/[0-9a-f-]{36}$'::text)),
    CONSTRAINT carrier_secrets_state_check CHECK ((state = ANY (ARRAY['active'::text, 'suspended'::text, 'deleted'::text]))),
    CONSTRAINT carrier_secrets_version_check CHECK ((version > 0))
);

CREATE TABLE control.commands (
    id uuid NOT NULL,
    actor_user_id uuid NOT NULL,
    scope text NOT NULL,
    command_kind text NOT NULL,
    idempotency_key text NOT NULL,
    request_digest bytea NOT NULL,
    expected_version bigint,
    state text DEFAULT 'admitted'::text NOT NULL,
    operation_id uuid,
    response_status integer,
    response_body jsonb,
    result_ref text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    completed_at timestamp with time zone,
    CONSTRAINT commands_check CHECK (((state = 'completed'::text) = (completed_at IS NOT NULL))),
    CONSTRAINT commands_check1 CHECK (((state <> 'completed'::text) OR (response_status IS NOT NULL))),
    CONSTRAINT commands_check2 CHECK (((response_body IS NULL) OR (result_ref IS NULL))),
    CONSTRAINT commands_command_kind_check CHECK (((btrim(command_kind) <> ''::text) AND (length(command_kind) <= 100))),
    CONSTRAINT commands_expected_version_check CHECK (((expected_version IS NULL) OR (expected_version > 0))),
    CONSTRAINT commands_idempotency_key_check CHECK (((length(idempotency_key) >= 1) AND (length(idempotency_key) <= 255) AND (idempotency_key ~ '^[A-Za-z0-9._:/-]+$'::text))),
    CONSTRAINT commands_request_digest_check CHECK ((octet_length(request_digest) = 32)),
    CONSTRAINT commands_response_status_check CHECK (((response_status >= 100) AND (response_status <= 599))),
    CONSTRAINT commands_scope_check CHECK (((btrim(scope) <> ''::text) AND (length(scope) <= 200))),
    CONSTRAINT commands_state_check CHECK ((state = ANY (ARRAY['admitted'::text, 'completed'::text])))
);

CREATE TABLE control.data_subject_exports (
    id uuid NOT NULL,
    data_subject_request_id uuid NOT NULL,
    storage_ref text NOT NULL,
    encryption_key_ref text NOT NULL,
    manifest_digest text NOT NULL,
    state text NOT NULL,
    ready_at timestamp with time zone,
    expires_at timestamp with time zone NOT NULL,
    consumed_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    nonce bytea,
    ciphertext bytea,
    plaintext_size bigint,
    content_type text DEFAULT 'application/json'::text NOT NULL,
    filename text,
    CONSTRAINT data_subject_exports_check CHECK ((expires_at > created_at)),
    CONSTRAINT data_subject_exports_check1 CHECK (((state <> 'ready'::text) OR (ready_at IS NOT NULL))),
    CONSTRAINT data_subject_exports_check2 CHECK (((state <> 'consumed'::text) OR (consumed_at IS NOT NULL))),
    CONSTRAINT data_subject_exports_ciphertext_check CHECK (((ciphertext IS NULL) OR ((octet_length(ciphertext) >= 17) AND (octet_length(ciphertext) <= 134217744)))),
    CONSTRAINT data_subject_exports_content_type_check CHECK ((content_type = 'application/json'::text)),
    CONSTRAINT data_subject_exports_encryption_key_ref_check CHECK ((btrim(encryption_key_ref) <> ''::text)),
    CONSTRAINT data_subject_exports_filename_check CHECK (((filename IS NULL) OR (filename ~ '^privacy-export-[0-9a-f-]{36}\.json$'::text))),
    CONSTRAINT data_subject_exports_manifest_digest_check CHECK ((manifest_digest ~ '^sha256:[0-9a-f]{64}$'::text)),
    CONSTRAINT data_subject_exports_nonce_check CHECK (((nonce IS NULL) OR (octet_length(nonce) = 12))),
    CONSTRAINT data_subject_exports_plaintext_size_check CHECK (((plaintext_size IS NULL) OR ((plaintext_size >= 1) AND (plaintext_size <= 134217728)))),
    CONSTRAINT data_subject_exports_ready_payload_check CHECK (((state <> 'ready'::text) OR ((nonce IS NOT NULL) AND (plaintext_size IS NOT NULL) AND (filename IS NOT NULL) AND (ready_at IS NOT NULL) AND (((storage_ref ~~ 'postgres:aead:%'::text) AND (ciphertext IS NOT NULL)) OR ((storage_ref ~~ 'file:%.aead'::text) AND (ciphertext IS NULL)))))),
    CONSTRAINT data_subject_exports_state_check CHECK ((state = ANY (ARRAY['preparing'::text, 'ready'::text, 'consumed'::text, 'expired'::text, 'revoked'::text]))),
    CONSTRAINT data_subject_exports_storage_ref_check CHECK ((btrim(storage_ref) <> ''::text))
);

CREATE VIEW control.data_subject_export_status AS
 SELECT id,
    data_subject_request_id,
    manifest_digest,
        CASE
            WHEN ((state = 'ready'::text) AND (expires_at <= now())) THEN 'expired'::text
            ELSE state
        END AS state,
    ready_at,
    expires_at,
    consumed_at,
    created_at,
    content_type,
    filename,
    plaintext_size
   FROM control.data_subject_exports e;

CREATE TABLE control.data_subject_processor_tasks (
    id uuid NOT NULL,
    data_subject_request_id uuid NOT NULL,
    processor_key text NOT NULL,
    action text NOT NULL,
    state text DEFAULT 'pending'::text NOT NULL,
    acknowledgement_ref text,
    safe_error_class text,
    version bigint DEFAULT 1 NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT data_subject_processor_tasks_action_check CHECK ((action = ANY (ARRAY['search'::text, 'export'::text, 'rectify'::text, 'erase'::text, 'restrict'::text, 'unrestrict'::text, 'object'::text]))),
    CONSTRAINT data_subject_processor_tasks_check CHECK (((state <> 'acknowledged'::text) OR (acknowledgement_ref IS NOT NULL))),
    CONSTRAINT data_subject_processor_tasks_state_check CHECK ((state = ANY (ARRAY['pending'::text, 'sent'::text, 'acknowledged'::text, 'failed'::text, 'not_applicable'::text]))),
    CONSTRAINT data_subject_processor_tasks_version_check CHECK ((version > 0))
);

CREATE TABLE control.data_subject_requests (
    id uuid NOT NULL,
    subject_user_id uuid NOT NULL,
    request_type text NOT NULL,
    scope jsonb DEFAULT '{}'::jsonb NOT NULL,
    status text DEFAULT 'received'::text NOT NULL,
    identity_verification_state text DEFAULT 'verified_session'::text NOT NULL,
    controller_required boolean DEFAULT true NOT NULL,
    requested_at timestamp with time zone DEFAULT now() NOT NULL,
    due_at timestamp with time zone DEFAULT (now() + '1 mon'::interval) NOT NULL,
    extended_due_at timestamp with time zone,
    extension_notification_ref text,
    decision_code text,
    approver_user_id uuid,
    decided_at timestamp with time zone,
    operation_id uuid,
    completed_at timestamp with time zone,
    version bigint DEFAULT 1 NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT data_subject_requests_check CHECK (((extended_due_at IS NULL) OR ((extended_due_at > due_at) AND (extension_notification_ref IS NOT NULL)))),
    CONSTRAINT data_subject_requests_check1 CHECK (((status <> ALL (ARRAY['approved'::text, 'refused'::text])) OR ((decision_code IS NOT NULL) AND (approver_user_id IS NOT NULL) AND (decided_at IS NOT NULL)))),
    CONSTRAINT data_subject_requests_check2 CHECK (((status <> 'completed'::text) OR (completed_at IS NOT NULL))),
    CONSTRAINT data_subject_requests_identity_verification_state_check CHECK ((identity_verification_state = ANY (ARRAY['pending'::text, 'verified_session'::text, 'verified_out_of_band'::text, 'failed'::text]))),
    CONSTRAINT data_subject_requests_request_type_check CHECK ((request_type = ANY (ARRAY['access'::text, 'rectification'::text, 'erasure'::text, 'restriction'::text, 'portability'::text, 'objection'::text]))),
    CONSTRAINT data_subject_requests_scope_check CHECK ((jsonb_typeof(scope) = 'object'::text)),
    CONSTRAINT data_subject_requests_status_check CHECK ((status = ANY (ARRAY['received'::text, 'identity_verification'::text, 'controller_review'::text, 'approved'::text, 'executing'::text, 'completed'::text, 'refused'::text, 'cancelled'::text]))),
    CONSTRAINT data_subject_requests_version_check CHECK ((version > 0))
);

CREATE TABLE control.deployment_driver_operations (
    idempotency_key text NOT NULL,
    workshop_id uuid,
    action text NOT NULL,
    request_digest text NOT NULL,
    state text DEFAULT 'in_progress'::text NOT NULL,
    response jsonb,
    safe_error text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    control_operation_id uuid,
    control_operation_attempt integer,
    control_operation_lease_owner text,
    target_key text,
    execution_token uuid,
    lease_expires_at timestamp with time zone,
    execution_attempt integer DEFAULT 0 NOT NULL,
    route_generation bigint,
    route_projection_digest text,
    route_fence_token bigint,
    release_executor_protocol_version smallint,
    release_route_snapshot_protocol_version smallint,
    release_effects_started_at timestamp with time zone,
    CONSTRAINT deployment_driver_operations_action_check CHECK ((action = ANY (ARRAY['provision'::text, 'reconcile'::text, 'lifecycle'::text, 'rehearse'::text, 'release'::text, 'erasure'::text, 'resume'::text, 'restrict'::text, 'carrier-secret'::text, 'carrier-secret-delete'::text, 'route-project'::text]))),
    CONSTRAINT deployment_driver_operations_check CHECK (((state = 'succeeded'::text) = (response IS NOT NULL))),
    CONSTRAINT deployment_driver_operations_execution_attempt_check CHECK ((execution_attempt >= 0)),
    CONSTRAINT deployment_driver_operations_execution_lease_check CHECK (((execution_token IS NULL) = (lease_expires_at IS NULL))),
    CONSTRAINT deployment_driver_operations_idempotency_key_check CHECK ((btrim(idempotency_key) <> ''::text)),
    CONSTRAINT deployment_driver_operations_release_binding_check CHECK (((action <> 'release'::text) OR (state <> 'in_progress'::text) OR (safe_error IS NOT NULL) OR ((control_operation_id IS NOT NULL) AND (control_operation_attempt IS NOT NULL) AND (control_operation_attempt > 0) AND (control_operation_lease_owner IS NOT NULL) AND (btrim(control_operation_lease_owner) <> ''::text) AND (target_key IS NOT NULL) AND (target_key ~ '^(initial|fleet)/[A-Za-z0-9._:-]{1,200}$'::text) AND (execution_token IS NOT NULL) AND (lease_expires_at IS NOT NULL) AND (execution_attempt > 0)))),
    CONSTRAINT deployment_driver_operations_release_executor_protocol_check CHECK (((release_executor_protocol_version IS NULL) OR (release_executor_protocol_version = 1))),
    CONSTRAINT deployment_driver_operations_release_route_snapshot_protocol_ch CHECK (((release_route_snapshot_protocol_version IS NULL) OR (release_route_snapshot_protocol_version = 2))),
    CONSTRAINT deployment_driver_operations_request_digest_check CHECK ((request_digest ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT deployment_driver_operations_route_active_binding CHECK (((route_generation IS NULL) OR (state <> 'in_progress'::text) OR (safe_error IS NOT NULL) OR ((control_operation_id IS NOT NULL) AND (control_operation_attempt IS NOT NULL) AND (control_operation_attempt > 0) AND (control_operation_lease_owner IS NOT NULL) AND (btrim(control_operation_lease_owner) <> ''::text) AND (execution_token IS NOT NULL) AND (lease_expires_at IS NOT NULL) AND (execution_attempt > 0)))),
    CONSTRAINT deployment_driver_operations_route_projection_shape CHECK ((((route_generation IS NULL) AND (route_projection_digest IS NULL) AND (route_fence_token IS NULL)) OR ((workshop_id IS NOT NULL) AND (route_generation > 0) AND (route_projection_digest ~ '^sha256:[0-9a-f]{64}$'::text) AND (route_fence_token > 0) AND (target_key = ('route/'::text || (workshop_id)::text))))),
    CONSTRAINT deployment_driver_operations_scope_check CHECK (((action = 'release'::text) = (workshop_id IS NULL))),
    CONSTRAINT deployment_driver_operations_state_check CHECK ((state = ANY (ARRAY['in_progress'::text, 'succeeded'::text, 'failed'::text])))
);

CREATE TABLE control.email_delivery_events (
    event_id uuid NOT NULL,
    outbox_id uuid NOT NULL,
    provider_message_id uuid NOT NULL,
    sns_message_id uuid NOT NULL,
    event_type text NOT NULL,
    occurred_at timestamp with time zone NOT NULL,
    received_at timestamp with time zone DEFAULT now() NOT NULL,
    workshop_id uuid NOT NULL,
    CONSTRAINT email_delivery_events_event_type_check CHECK ((event_type = ANY (ARRAY['email_queued'::text, 'email_deferred'::text, 'email_delivered'::text, 'email_dropped'::text, 'email_spam'::text, 'email_mailbox_not_found'::text, 'email_blocklisted'::text])))
);

CREATE TABLE control.email_suppressions (
    workshop_id uuid NOT NULL,
    recipient text NOT NULL,
    reason text NOT NULL,
    source_event_id uuid NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT email_suppressions_reason_check CHECK ((reason = ANY (ARRAY['dropped'::text, 'spam'::text, 'mailbox_not_found'::text, 'blocklisted'::text])))
);

CREATE TABLE control.entitlements (
    workshop_id uuid NOT NULL,
    version bigint NOT NULL,
    plan text NOT NULL,
    status text NOT NULL,
    limits jsonb DEFAULT '{}'::jsonb NOT NULL,
    expires_at timestamp with time zone,
    signature text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT entitlements_version_check CHECK ((version > 0))
);

CREATE TABLE control.erasure_restore_replays (
    id uuid NOT NULL,
    tombstone_id uuid NOT NULL,
    recovery_point_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    required_locations text[] NOT NULL,
    completed_locations text[] DEFAULT '{}'::text[] NOT NULL,
    state text DEFAULT 'pending'::text NOT NULL,
    safe_error_class text,
    started_at timestamp with time zone,
    completed_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    workshop_id uuid NOT NULL,
    CONSTRAINT erasure_restore_replays_check CHECK ((completed_locations <@ required_locations)),
    CONSTRAINT erasure_restore_replays_check1 CHECK (((state <> 'complete'::text) OR ((completed_locations @> required_locations) AND (completed_at IS NOT NULL)))),
    CONSTRAINT erasure_restore_replays_required_locations_check CHECK ((cardinality(required_locations) > 0)),
    CONSTRAINT erasure_restore_replays_safe_error_class_check CHECK (((safe_error_class IS NULL) OR (safe_error_class ~ '^[a-z][a-z0-9_]{0,99}$'::text))),
    CONSTRAINT erasure_restore_replays_state_check CHECK ((state = ANY (ARRAY['pending'::text, 'applying'::text, 'complete'::text, 'failed'::text])))
);

CREATE TABLE control.erasure_subject_lookups (
    tombstone_id uuid NOT NULL,
    key_id text NOT NULL,
    nonce bytea NOT NULL,
    ciphertext bytea NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT erasure_subject_lookups_ciphertext_check CHECK (((octet_length(ciphertext) >= 17) AND (octet_length(ciphertext) <= 4112))),
    CONSTRAINT erasure_subject_lookups_key_id_check CHECK ((key_id ~ '^[A-Za-z0-9_.-]{1,100}$'::text)),
    CONSTRAINT erasure_subject_lookups_nonce_check CHECK ((octet_length(nonce) = 12))
);

CREATE TABLE control.erasure_tombstones (
    id uuid NOT NULL,
    subject_key uuid NOT NULL,
    subject_user_id uuid,
    workshop_id uuid,
    source_request_id uuid NOT NULL,
    sequence bigint NOT NULL,
    applies_before timestamp with time zone DEFAULT now() NOT NULL,
    required_locations text[] NOT NULL,
    completed_locations text[] DEFAULT '{}'::text[] NOT NULL,
    state text DEFAULT 'pending'::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    completed_at timestamp with time zone,
    CONSTRAINT erasure_tombstones_check CHECK ((completed_locations <@ required_locations)),
    CONSTRAINT erasure_tombstones_check1 CHECK (((state <> 'complete'::text) OR ((completed_locations @> required_locations) AND (completed_at IS NOT NULL)))),
    CONSTRAINT erasure_tombstones_state_check CHECK ((state = ANY (ARRAY['pending'::text, 'applying'::text, 'complete'::text, 'held'::text])))
);

ALTER TABLE control.erasure_tombstones ALTER COLUMN sequence ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME control.erasure_tombstones_sequence_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);

CREATE TABLE control.external_identities (
    id uuid NOT NULL,
    user_id uuid NOT NULL,
    issuer text NOT NULL,
    subject text NOT NULL,
    email_at_link text,
    linked_at timestamp with time zone DEFAULT now() NOT NULL,
    disabled_at timestamp with time zone
);

CREATE TABLE control.odoo_databases (
    id uuid NOT NULL,
    workshop_id uuid NOT NULL,
    service_instance_id uuid,
    kind text NOT NULL,
    database_ref text NOT NULL,
    public_hostname text,
    label text NOT NULL,
    state text DEFAULT 'provisioning'::text NOT NULL,
    source_database_id uuid,
    routable boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    last_restored_at timestamp with time zone,
    deleted_at timestamp with time zone,
    connection_limit_before_lifecycle integer,
    CONSTRAINT odoo_databases_check CHECK (((public_hostname IS NULL) OR (public_hostname <> database_ref))),
    CONSTRAINT odoo_databases_check1 CHECK (((kind = 'primary'::text) = (routable AND (public_hostname IS NOT NULL)))),
    CONSTRAINT odoo_databases_check2 CHECK (((kind = 'duplicate'::text) = (source_database_id IS NOT NULL))),
    CONSTRAINT odoo_databases_connection_limit_before_lifecycle_check CHECK (((connection_limit_before_lifecycle IS NULL) OR (connection_limit_before_lifecycle >= '-1'::integer))),
    CONSTRAINT odoo_databases_database_ref_check CHECK ((database_ref ~ '^mb_[0-9a-f]{32}$'::text)),
    CONSTRAINT odoo_databases_kind_check CHECK ((kind = ANY (ARRAY['primary'::text, 'duplicate'::text]))),
    CONSTRAINT odoo_databases_label_check CHECK ((btrim(label) <> ''::text)),
    CONSTRAINT odoo_databases_public_hostname_check CHECK (((public_hostname IS NULL) OR (public_hostname = lower(public_hostname)))),
    CONSTRAINT odoo_databases_public_hostname_check1 CHECK (((public_hostname IS NULL) OR (public_hostname ~ '^[a-z0-9][a-z0-9.-]*[a-z0-9]$'::text))),
    CONSTRAINT odoo_databases_state_check CHECK ((state = ANY (ARRAY['provisioning'::text, 'ready'::text, 'snapshotting'::text, 'restoring'::text, 'duplicating'::text, 'suspended'::text, 'failed'::text, 'deleted'::text])))
);

CREATE TABLE control.service_instances (
    id uuid NOT NULL,
    workshop_id uuid NOT NULL,
    service text NOT NULL,
    base_url text NOT NULL,
    secret_ref text NOT NULL,
    release_id text,
    desired_epoch integer DEFAULT 1 NOT NULL,
    applied_epoch integer DEFAULT 0 NOT NULL,
    health text DEFAULT 'provisioning'::text NOT NULL,
    last_observed_at timestamp with time zone,
    safe_error_class text,
    runtime_spec jsonb,
    CONSTRAINT service_instances_check CHECK (((applied_epoch >= 0) AND (applied_epoch <= desired_epoch))),
    CONSTRAINT service_instances_desired_epoch_check CHECK ((desired_epoch > 0)),
    CONSTRAINT service_instances_health_check CHECK ((health = ANY (ARRAY['provisioning'::text, 'ready'::text, 'degraded'::text, 'suspended'::text, 'failed'::text]))),
    CONSTRAINT service_instances_runtime_spec_check CHECK (((runtime_spec IS NULL) OR ((service = 'paperless'::text) AND (jsonb_typeof(runtime_spec) = 'object'::text) AND (runtime_spec ?& ARRAY['version'::text, 'image'::text, 'config_digest'::text, 'container_name'::text, 'database_ref'::text, 'database_role'::text, 'redis_identity'::text, 'public_hostname'::text, 'volumes'::text]) AND ((runtime_spec - ARRAY['version'::text, 'image'::text, 'config_digest'::text, 'container_name'::text, 'database_ref'::text, 'database_role'::text, 'redis_identity'::text, 'public_hostname'::text, 'volumes'::text]) = '{}'::jsonb) AND ((runtime_spec ->> 'version'::text) = '1'::text) AND ((runtime_spec ->> 'config_digest'::text) ~ '^[a-f0-9]{64}$'::text) AND (jsonb_typeof((runtime_spec -> 'volumes'::text)) = 'array'::text)))),
    CONSTRAINT service_instances_service_check CHECK ((service = ANY (ARRAY['odoo'::text, 'paperless'::text])))
);

CREATE TABLE control.webshop_domains (
    id uuid NOT NULL,
    workshop_id uuid NOT NULL,
    hostname text NOT NULL,
    verification_name text NOT NULL,
    verification_value text NOT NULL,
    routing_target text NOT NULL,
    state text DEFAULT 'ownership_pending'::text NOT NULL,
    desired_state text DEFAULT 'active'::text NOT NULL,
    dns_state text DEFAULT 'pending'::text NOT NULL,
    certificate_state text DEFAULT 'pending'::text NOT NULL,
    ownership_verified_at timestamp with time zone,
    dns_observed_at timestamp with time zone,
    certificate_observed_at timestamp with time zone,
    last_health_checked_at timestamp with time zone,
    last_error_class text,
    canonical boolean DEFAULT false NOT NULL,
    redirect_target text,
    provider_ref text,
    edge_verification_records jsonb DEFAULT '[]'::jsonb NOT NULL,
    operation_id uuid,
    created_by uuid NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    disconnected_at timestamp with time zone,
    version bigint DEFAULT 1 NOT NULL,
    CONSTRAINT webshop_domains_certificate_state_check CHECK ((certificate_state = ANY (ARRAY['pending'::text, 'provisioning'::text, 'active'::text, 'failed'::text, 'expired'::text]))),
    CONSTRAINT webshop_domains_check CHECK ((verification_name = ('_mb-challenge.'::text || hostname))),
    CONSTRAINT webshop_domains_check1 CHECK (((redirect_target IS NULL) OR (redirect_target <> hostname))),
    CONSTRAINT webshop_domains_check2 CHECK (((state = 'disconnected'::text) = (disconnected_at IS NOT NULL))),
    CONSTRAINT webshop_domains_check3 CHECK (((state <> 'active'::text) OR ((ownership_verified_at IS NOT NULL) AND (dns_state = 'verified'::text) AND (certificate_state = 'active'::text) AND (provider_ref IS NOT NULL)))),
    CONSTRAINT webshop_domains_desired_state_check CHECK ((desired_state = ANY (ARRAY['active'::text, 'disconnected'::text]))),
    CONSTRAINT webshop_domains_dns_state_check CHECK ((dns_state = ANY (ARRAY['pending'::text, 'verified'::text, 'failed'::text]))),
    CONSTRAINT webshop_domains_edge_verification_records_check CHECK ((jsonb_typeof(edge_verification_records) = 'array'::text)),
    CONSTRAINT webshop_domains_hostname_check CHECK ((hostname = lower(hostname))),
    CONSTRAINT webshop_domains_hostname_check1 CHECK ((hostname ~ '^[a-z0-9][a-z0-9.-]*[a-z0-9]$'::text)),
    CONSTRAINT webshop_domains_hostname_check2 CHECK ((hostname !~ '\.\.'::text)),
    CONSTRAINT webshop_domains_routing_target_check CHECK ((routing_target ~ '^[a-z0-9][a-z0-9.-]*[a-z0-9]$'::text)),
    CONSTRAINT webshop_domains_state_check CHECK ((state = ANY (ARRAY['ownership_pending'::text, 'dns_pending'::text, 'certificate_pending'::text, 'testing'::text, 'active'::text, 'action_required'::text, 'suspended'::text, 'disconnecting'::text, 'disconnected'::text]))),
    CONSTRAINT webshop_domains_verification_value_check CHECK ((verification_value ~ '^mb-verification=[A-Za-z0-9]{32}$'::text)),
    CONSTRAINT webshop_domains_version_check CHECK ((version > 0))
);

CREATE TABLE control.workshop_modules (
    workshop_id uuid NOT NULL,
    module_key text NOT NULL,
    state text NOT NULL,
    operation_id uuid,
    requested_by uuid NOT NULL,
    requested_at timestamp with time zone DEFAULT now() NOT NULL,
    enabled_at timestamp with time zone,
    version bigint DEFAULT 1 NOT NULL,
    registry_version integer DEFAULT 1 NOT NULL,
    application_release_id text,
    entitlement_version bigint,
    resolved_implementation jsonb DEFAULT '{}'::jsonb NOT NULL,
    restriction_reason text,
    restriction_evidence jsonb,
    restricted_at timestamp with time zone,
    CONSTRAINT workshop_modules_enabled_at_check CHECK (((state <> 'enabled'::text) OR (enabled_at IS NOT NULL))),
    CONSTRAINT workshop_modules_entitlement_version_check CHECK (((entitlement_version IS NULL) OR (entitlement_version > 0))),
    CONSTRAINT workshop_modules_module_key_format CHECK ((module_key ~ '^[a-z0-9][a-z0-9-]{1,63}$'::text)),
    CONSTRAINT workshop_modules_resolved_implementation_check CHECK ((jsonb_typeof(resolved_implementation) = 'object'::text)),
    CONSTRAINT workshop_modules_restricted_evidence_check CHECK (((state <> 'restricted'::text) OR ((restriction_reason IS NOT NULL) AND (restriction_evidence IS NOT NULL) AND (restriction_evidence <> '{}'::jsonb) AND (restricted_at IS NOT NULL)))),
    CONSTRAINT workshop_modules_restriction_evidence_check CHECK (((restriction_evidence IS NULL) OR (jsonb_typeof(restriction_evidence) = 'object'::text))),
    CONSTRAINT workshop_modules_restriction_reason_check CHECK (((restriction_reason IS NULL) OR (restriction_reason ~ '^[a-z][a-z0-9_]{0,63}$'::text))),
    CONSTRAINT workshop_modules_state_check CHECK ((state = ANY (ARRAY['requested'::text, 'installing'::text, 'enabled'::text, 'failed'::text, 'restricting'::text, 'restricted'::text]))),
    CONSTRAINT workshop_modules_version_check CHECK ((version > 0))
);

CREATE TABLE control.workshop_routes (
    workshop_id uuid NOT NULL,
    present boolean NOT NULL,
    generation bigint DEFAULT 1 NOT NULL,
    maintenance boolean DEFAULT false NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT workshop_routes_generation_check CHECK ((generation > 0))
);

CREATE TABLE control.workshops (
    id uuid NOT NULL,
    slug text NOT NULL,
    display_name text NOT NULL,
    legal_name text,
    country_code text,
    time_zone text NOT NULL,
    plan text DEFAULT 'trial'::text NOT NULL,
    status text DEFAULT 'provisioning'::text NOT NULL,
    version bigint DEFAULT 1 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT workshops_country_code_check CHECK ((country_code ~ '^[A-Z]{2}$'::text)),
    CONSTRAINT workshops_display_name_check CHECK ((btrim(display_name) <> ''::text)),
    CONSTRAINT workshops_slug_check CHECK ((slug ~ '^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$'::text)),
    CONSTRAINT workshops_status_check CHECK ((status = ANY (ARRAY['provisioning'::text, 'trial'::text, 'active'::text, 'past_due'::text, 'restricted'::text, 'suspended'::text, 'deleting'::text, 'deleted'::text]))),
    CONSTRAINT workshops_version_check CHECK ((version > 0))
);

CREATE VIEW control.gateway_routes AS
 SELECT route.workshop_id,
    database.id AS database_id,
    database.database_ref,
    database.public_hostname,
    workshop.slug,
    COALESCE(( SELECT
                CASE
                    WHEN (module.state = ANY (ARRAY['installing'::text, 'enabled'::text])) THEN 'read_write'::text
                    WHEN (module.state = ANY (ARRAY['restricting'::text, 'restricted'::text])) THEN 'read_only'::text
                    ELSE 'absent'::text
                END AS "case"
           FROM (control.workshop_modules module
             JOIN control.service_instances paperless ON (((paperless.workshop_id = module.workshop_id) AND (paperless.service = 'paperless'::text) AND (paperless.health = 'ready'::text))))
          WHERE ((module.workshop_id = workshop.id) AND (module.module_key = 'documents'::text))), 'absent'::text) AS paperless_mode,
    COALESCE(( SELECT jsonb_agg(jsonb_build_object('hostname', domain.hostname, 'canonical', domain.canonical) ORDER BY domain.hostname) AS jsonb_agg
           FROM control.webshop_domains domain
          WHERE ((domain.workshop_id = workshop.id) AND (domain.state = ANY (ARRAY['testing'::text, 'active'::text])) AND (domain.desired_state = 'active'::text))), '[]'::jsonb) AS custom_hostnames,
    route.maintenance
   FROM ((control.workshop_routes route
     JOIN control.workshops workshop ON ((workshop.id = route.workshop_id)))
     JOIN control.odoo_databases database ON (((database.workshop_id = route.workshop_id) AND (database.kind = 'primary'::text) AND (database.deleted_at IS NULL))))
  WHERE route.present;

CREATE TABLE control.invitations (
    id uuid NOT NULL,
    workshop_id uuid NOT NULL,
    email text NOT NULL,
    role text NOT NULL,
    token_hash bytea,
    locale text DEFAULT 'en'::text NOT NULL,
    invited_by uuid NOT NULL,
    idempotency_key text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    sent_count integer DEFAULT 1 NOT NULL,
    last_sent_at timestamp with time zone DEFAULT now() NOT NULL,
    accepted_at timestamp with time zone,
    accepted_user_id uuid,
    revoked_at timestamp with time zone,
    token_generation integer DEFAULT 1 NOT NULL,
    retention_sequence bigint NOT NULL,
    CONSTRAINT invitations_check CHECK ((expires_at > created_at)),
    CONSTRAINT invitations_check1 CHECK (((accepted_at IS NULL) OR (accepted_user_id IS NOT NULL))),
    CONSTRAINT invitations_check2 CHECK (((accepted_at IS NULL) OR (revoked_at IS NULL))),
    CONSTRAINT invitations_email_check CHECK (((email = lower(btrim(email))) AND (email <> ''::text))),
    CONSTRAINT invitations_idempotency_key_check CHECK ((idempotency_key <> ''::text)),
    CONSTRAINT invitations_locale_check CHECK ((locale = ANY (ARRAY['en'::text, 'fr'::text]))),
    CONSTRAINT invitations_role_check CHECK ((role = ANY (ARRAY['viewer'::text, 'artisan'::text, 'accountant'::text, 'studio_manager'::text]))),
    CONSTRAINT invitations_sent_count_check CHECK ((sent_count > 0)),
    CONSTRAINT invitations_token_generation_check CHECK ((token_generation > 0)),
    CONSTRAINT invitations_token_hash_check CHECK ((octet_length(token_hash) = 32))
);

CREATE SEQUENCE control.invitations_retention_sequence
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE control.invitations_retention_sequence OWNED BY control.invitations.retention_sequence;

CREATE TABLE control.legal_holds (
    id uuid NOT NULL,
    scope jsonb NOT NULL,
    reason_code text NOT NULL,
    approval_ref text NOT NULL,
    imposed_by uuid NOT NULL,
    imposed_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    released_at timestamp with time zone,
    released_by uuid,
    release_reason_code text,
    version bigint DEFAULT 1 NOT NULL,
    CONSTRAINT legal_holds_approval_ref_check CHECK ((btrim(approval_ref) <> ''::text)),
    CONSTRAINT legal_holds_check CHECK ((expires_at > imposed_at)),
    CONSTRAINT legal_holds_check1 CHECK ((((released_at IS NULL) AND (released_by IS NULL) AND (release_reason_code IS NULL)) OR ((released_at IS NOT NULL) AND (released_by IS NOT NULL) AND (release_reason_code IS NOT NULL)))),
    CONSTRAINT legal_holds_reason_code_check CHECK ((btrim(reason_code) <> ''::text)),
    CONSTRAINT legal_holds_scope_check CHECK ((jsonb_typeof(scope) = 'object'::text)),
    CONSTRAINT legal_holds_scope_check1 CHECK (((scope ? 'datasets'::text) AND (jsonb_typeof((scope -> 'datasets'::text)) = 'array'::text) AND (jsonb_array_length((scope -> 'datasets'::text)) > 0))),
    CONSTRAINT legal_holds_scope_check2 CHECK (((NOT (scope ? 'workshop_ids'::text)) OR (jsonb_typeof((scope -> 'workshop_ids'::text)) = 'array'::text))),
    CONSTRAINT legal_holds_scope_check3 CHECK (((NOT (scope ? 'subject_user_ids'::text)) OR (jsonb_typeof((scope -> 'subject_user_ids'::text)) = 'array'::text))),
    CONSTRAINT legal_holds_version_check CHECK ((version > 0))
);

CREATE TABLE control.membership_targets (
    workshop_id uuid NOT NULL,
    user_id uuid NOT NULL,
    target text NOT NULL,
    desired_epoch integer NOT NULL,
    applied_epoch integer DEFAULT 0 NOT NULL,
    state text DEFAULT 'pending'::text NOT NULL,
    safe_error_class text,
    observed_at timestamp with time zone,
    CONSTRAINT membership_targets_check CHECK (((applied_epoch >= 0) AND (applied_epoch <= desired_epoch))),
    CONSTRAINT membership_targets_desired_epoch_check CHECK ((desired_epoch > 0)),
    CONSTRAINT membership_targets_state_check CHECK ((state = ANY (ARRAY['pending'::text, 'ready'::text, 'degraded'::text, 'disabled'::text]))),
    CONSTRAINT membership_targets_target_check CHECK ((target = ANY (ARRAY['rauthy'::text, 'odoo'::text, 'paperless'::text])))
);

CREATE TABLE control.memberships (
    workshop_id uuid NOT NULL,
    user_id uuid NOT NULL,
    role text NOT NULL,
    status text DEFAULT 'active'::text NOT NULL,
    authority_epoch integer DEFAULT 1 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    revoked_at timestamp with time zone,
    version bigint DEFAULT 1 NOT NULL,
    CONSTRAINT memberships_authority_epoch_check CHECK ((authority_epoch > 0)),
    CONSTRAINT memberships_check CHECK (((status = 'revoked'::text) = (revoked_at IS NOT NULL))),
    CONSTRAINT memberships_role_check CHECK ((role = ANY (ARRAY['viewer'::text, 'artisan'::text, 'accountant'::text, 'studio_manager'::text, 'owner'::text]))),
    CONSTRAINT memberships_status_check CHECK ((status = ANY (ARRAY['active'::text, 'revoked'::text]))),
    CONSTRAINT memberships_version_check CHECK ((version > 0))
);

CREATE TABLE control.operations (
    id uuid NOT NULL,
    kind text NOT NULL,
    queue text NOT NULL,
    workshop_id uuid,
    target_user_id uuid,
    desired_epoch integer,
    payload jsonb NOT NULL,
    requested_by uuid,
    correlation_id uuid NOT NULL,
    idempotency_key text NOT NULL,
    state text DEFAULT 'pending'::text NOT NULL,
    attempt integer DEFAULT 0 NOT NULL,
    max_attempts integer DEFAULT 12 NOT NULL,
    next_attempt_at timestamp with time zone DEFAULT now() NOT NULL,
    leased_by text,
    lease_expires_at timestamp with time zone,
    failure_class text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    finished_at timestamp with time zone,
    progress_percent smallint DEFAULT 0 NOT NULL,
    progress_phase text,
    progress_message text,
    progress_updated_at timestamp with time zone,
    checkpoint jsonb,
    trace_parent text,
    trace_state text,
    retention_sequence bigint NOT NULL,
    CONSTRAINT operation_trace_parent_format CHECK (((trace_parent IS NULL) OR (trace_parent ~ '^[0-9a-f]{2}-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$'::text))),
    CONSTRAINT operation_trace_state_bounded CHECK (((trace_state IS NULL) OR ((length(trace_state) >= 1) AND (length(trace_state) <= 512) AND (trace_state !~ '[\r\n]'::text)))),
    CONSTRAINT operations_attempt_check CHECK ((attempt >= 0)),
    CONSTRAINT operations_check CHECK (((state = 'in_flight'::text) = (leased_by IS NOT NULL))),
    CONSTRAINT operations_check1 CHECK (((state = 'in_flight'::text) = (lease_expires_at IS NOT NULL))),
    CONSTRAINT operations_checkpoint_check CHECK (((checkpoint IS NULL) OR (jsonb_typeof(checkpoint) = 'object'::text))),
    CONSTRAINT operations_desired_epoch_check CHECK (((desired_epoch IS NULL) OR (desired_epoch > 0))),
    CONSTRAINT operations_idempotency_key_check CHECK ((idempotency_key <> ''::text)),
    CONSTRAINT operations_kind_check CHECK ((kind = ANY (ARRAY['tenant.provision'::text, 'membership.reconcile'::text, 'entitlement.apply'::text, 'invoice.capture'::text, 'inventory.capture.extract'::text, 'tenant.reconcile'::text, 'tenant.lifecycle'::text, 'email.delivery'::text, 'module.enable'::text, 'module.restrict'::text, 'odoo.release.adopt'::text, 'privacy.retention'::text, 'privacy.data_subject_request'::text, 'webshop-domain.reconcile'::text, 'webshop-email-domain.reconcile'::text, 'webshop-onboarding.reconcile'::text]))),
    CONSTRAINT operations_max_attempts_check CHECK (((max_attempts >= 1) AND (max_attempts <= 100))),
    CONSTRAINT operations_payload_check CHECK ((jsonb_typeof(payload) = 'object'::text)),
    CONSTRAINT operations_progress_percent_check CHECK (((progress_percent >= 0) AND (progress_percent <= 100))),
    CONSTRAINT operations_state_check CHECK ((state = ANY (ARRAY['pending'::text, 'in_flight'::text, 'awaiting_reconciliation'::text, 'succeeded'::text, 'dead_letter'::text])))
);

CREATE SEQUENCE control.operations_retention_sequence
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE control.operations_retention_sequence OWNED BY control.operations.retention_sequence;

CREATE TABLE control.outbox (
    id uuid NOT NULL,
    kind text NOT NULL,
    recipient text NOT NULL,
    template text NOT NULL,
    payload jsonb NOT NULL,
    state text DEFAULT 'queued'::text NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    next_attempt_at timestamp with time zone DEFAULT now() NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    sent_at timestamp with time zone,
    invitation_id uuid,
    token_generation integer,
    capability_issued_at timestamp with time zone,
    capability_expires_at timestamp with time zone,
    signing_key_id text,
    workshop_id uuid NOT NULL,
    source_key text,
    provider_message_id uuid,
    delivery_state text DEFAULT 'pending'::text NOT NULL,
    last_event_at timestamp with time zone,
    provider_domain_id uuid,
    retention_sequence bigint NOT NULL,
    CONSTRAINT outbox_delivery_state_check CHECK ((delivery_state = ANY (ARRAY['pending'::text, 'submitted'::text, 'delivered'::text, 'deferred'::text, 'bounced'::text, 'complained'::text, 'suppressed'::text]))),
    CONSTRAINT outbox_invitation_capability_metadata CHECK (((kind <> 'invitation'::text) OR ((invitation_id IS NOT NULL) AND (token_generation IS NOT NULL) AND (token_generation > 0) AND (capability_issued_at IS NOT NULL) AND (capability_expires_at > capability_issued_at) AND (signing_key_id IS NOT NULL) AND (btrim(signing_key_id) <> ''::text) AND (NOT (payload ? 'accept_url'::text)) AND (NOT (payload ? 'token'::text))))),
    CONSTRAINT outbox_kind_shape_check CHECK ((((kind = 'invitation'::text) AND (template = 'workshop-invitation'::text) AND (invitation_id IS NOT NULL) AND (token_generation IS NOT NULL) AND (capability_issued_at IS NOT NULL) AND (capability_expires_at IS NOT NULL) AND (signing_key_id IS NOT NULL) AND (source_key IS NULL)) OR ((kind = 'odoo_transactional'::text) AND (template = 'odoo-rendered-v1'::text) AND (invitation_id IS NULL) AND (token_generation IS NULL) AND (capability_issued_at IS NULL) AND (capability_expires_at IS NULL) AND (signing_key_id IS NULL) AND (source_key IS NOT NULL)))),
    CONSTRAINT outbox_source_scope CHECK ((((kind = 'odoo_transactional'::text) AND (workshop_id IS NOT NULL) AND (source_key IS NOT NULL) AND ((length(source_key) >= 1) AND (length(source_key) <= 255)) AND (source_key ~ '^[A-Za-z0-9._:/-]+$'::text) AND (template = 'odoo-rendered-v1'::text)) OR ((kind <> 'odoo_transactional'::text) AND (source_key IS NULL)))),
    CONSTRAINT outbox_state_check CHECK ((state = ANY (ARRAY['queued'::text, 'sending'::text, 'sent'::text, 'deferred'::text, 'dead_letter'::text])))
);

CREATE SEQUENCE control.outbox_retention_sequence
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE control.outbox_retention_sequence OWNED BY control.outbox.retention_sequence;

CREATE TABLE control.ownership_transfers (
    id uuid NOT NULL,
    workshop_id uuid NOT NULL,
    from_user_id uuid NOT NULL,
    to_user_id uuid NOT NULL,
    idempotency_key text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    accepted_at timestamp with time zone,
    revoked_at timestamp with time zone,
    CONSTRAINT ownership_transfers_check CHECK ((from_user_id <> to_user_id)),
    CONSTRAINT ownership_transfers_check1 CHECK ((expires_at > created_at)),
    CONSTRAINT ownership_transfers_check2 CHECK (((accepted_at IS NULL) OR (revoked_at IS NULL))),
    CONSTRAINT ownership_transfers_idempotency_key_check CHECK ((idempotency_key <> ''::text))
);

CREATE TABLE control.periodic_admission_cursors (
    workflow text NOT NULL,
    after_id uuid,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT periodic_admission_cursors_workflow_check CHECK ((workflow = ANY (ARRAY['tenant-reconcile'::text, 'webshop-domain'::text, 'webshop-email-domain'::text])))
);

CREATE TABLE control.platform_authority_state (
    singleton boolean DEFAULT true NOT NULL,
    initial_admin_bootstrapped boolean DEFAULT false NOT NULL,
    bootstrapped_at timestamp with time zone,
    CONSTRAINT platform_authority_state_check CHECK ((initial_admin_bootstrapped = (bootstrapped_at IS NOT NULL))),
    CONSTRAINT platform_authority_state_singleton_check CHECK (singleton)
);

CREATE TABLE control.platform_role_assignments (
    id uuid NOT NULL,
    user_id uuid NOT NULL,
    role text NOT NULL,
    granted_by uuid,
    grant_reason_code text NOT NULL,
    granted_at timestamp with time zone DEFAULT now() NOT NULL,
    revoked_at timestamp with time zone,
    revoked_by uuid,
    revoke_reason_code text,
    version bigint DEFAULT 1 NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT platform_role_assignments_check CHECK (((revoked_at IS NULL) = ((revoked_by IS NULL) AND (revoke_reason_code IS NULL)))),
    CONSTRAINT platform_role_assignments_grant_reason_code_check CHECK ((btrim(grant_reason_code) <> ''::text)),
    CONSTRAINT platform_role_assignments_role_check CHECK ((role = ANY (ARRAY['technical_admin'::text, 'release_operator'::text, 'privacy_reviewer'::text, 'security_responder'::text, 'auditor'::text]))),
    CONSTRAINT platform_role_assignments_version_check CHECK ((version > 0))
);

CREATE TABLE control.privacy_export_cleanup_lease (
    singleton boolean DEFAULT true NOT NULL,
    lease_owner text,
    lease_token uuid,
    lease_expires_at timestamp with time zone,
    fence_token bigint DEFAULT 0 NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT privacy_export_cleanup_lease_fence_token_check CHECK ((fence_token >= 0)),
    CONSTRAINT privacy_export_cleanup_lease_identity_check CHECK ((((lease_owner IS NULL) AND (lease_token IS NULL) AND (lease_expires_at IS NULL)) OR ((lease_owner IS NOT NULL) AND (btrim(lease_owner) <> ''::text) AND (lease_token IS NOT NULL) AND (lease_expires_at IS NOT NULL)))),
    CONSTRAINT privacy_export_cleanup_lease_singleton_check CHECK (singleton)
);

CREATE TABLE control.privacy_incidents (
    id uuid NOT NULL,
    discovered_at timestamp with time zone NOT NULL,
    controller_awareness_at timestamp with time zone,
    authority_deadline_at timestamp with time zone,
    affected_categories text[] NOT NULL,
    affected_workshop_ids uuid[] DEFAULT '{}'::uuid[] NOT NULL,
    estimated_subject_count bigint,
    containment_state text NOT NULL,
    risk_level text,
    notification_required boolean,
    decision_ref text,
    authority_notification_ref text,
    subject_notification_ref text,
    version bigint DEFAULT 1 NOT NULL,
    created_by uuid NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT privacy_incidents_affected_categories_check CHECK ((cardinality(affected_categories) > 0)),
    CONSTRAINT privacy_incidents_check CHECK (((notification_required IS NULL) OR (decision_ref IS NOT NULL))),
    CONSTRAINT privacy_incidents_check1 CHECK (((notification_required IS DISTINCT FROM true) OR (controller_awareness_at IS NOT NULL))),
    CONSTRAINT privacy_incidents_containment_state_check CHECK ((containment_state = ANY (ARRAY['investigating'::text, 'contained'::text, 'eradicated'::text, 'monitoring'::text, 'closed'::text]))),
    CONSTRAINT privacy_incidents_estimated_subject_count_check CHECK (((estimated_subject_count IS NULL) OR (estimated_subject_count >= 0))),
    CONSTRAINT privacy_incidents_risk_level_check CHECK ((risk_level = ANY (ARRAY['undetermined'::text, 'low'::text, 'medium'::text, 'high'::text])))
);

CREATE TABLE control.privacy_platform_state (
    singleton boolean DEFAULT true NOT NULL,
    controller_ref text,
    dpo_ref text,
    production_personal_data_allowed boolean DEFAULT false NOT NULL,
    approved_retention_policy_version integer,
    approved_processing_register_version integer,
    dpia_approval_ref text,
    version bigint DEFAULT 1 NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT privacy_platform_state_check CHECK (((NOT production_personal_data_allowed) OR ((controller_ref IS NOT NULL) AND (btrim(controller_ref) <> ''::text) AND (approved_retention_policy_version IS NOT NULL) AND (approved_processing_register_version IS NOT NULL) AND (dpia_approval_ref IS NOT NULL) AND (btrim(dpia_approval_ref) <> ''::text)))),
    CONSTRAINT privacy_platform_state_singleton_check CHECK (singleton),
    CONSTRAINT privacy_platform_state_version_check CHECK ((version > 0))
);

CREATE TABLE control.processing_holds (
    id uuid NOT NULL,
    data_subject_request_id uuid NOT NULL,
    subject_user_id uuid NOT NULL,
    workshop_id uuid,
    exception_scope text[] DEFAULT ARRAY['storage'::text] NOT NULL,
    active boolean DEFAULT true NOT NULL,
    imposed_at timestamp with time zone DEFAULT now() NOT NULL,
    released_at timestamp with time zone,
    released_by uuid,
    release_reason_code text,
    CONSTRAINT processing_holds_check CHECK ((active = ((released_at IS NULL) AND (released_by IS NULL) AND (release_reason_code IS NULL)))),
    CONSTRAINT processing_holds_exception_scope_check CHECK ((exception_scope <@ ARRAY['storage'::text, 'legal_claims'::text, 'security'::text]))
);

CREATE TABLE control.processing_register_versions (
    version integer NOT NULL,
    status text NOT NULL,
    activities jsonb NOT NULL,
    register_digest text NOT NULL,
    controller_ref text,
    approval_ref text,
    approved_by uuid,
    approved_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT processing_register_versions_activities_check CHECK ((jsonb_typeof(activities) = 'array'::text)),
    CONSTRAINT processing_register_versions_check CHECK (((status = 'approved'::text) = ((approval_ref IS NOT NULL) AND (approved_by IS NOT NULL) AND (approved_at IS NOT NULL)))),
    CONSTRAINT processing_register_versions_register_digest_check CHECK ((register_digest ~ '^sha256:[0-9a-f]{64}$'::text)),
    CONSTRAINT processing_register_versions_status_check CHECK ((status = ANY (ARRAY['draft'::text, 'approval_required'::text, 'approved'::text, 'retired'::text]))),
    CONSTRAINT processing_register_versions_version_check CHECK ((version > 0))
);

CREATE TABLE control.processor_approvals (
    id uuid NOT NULL,
    processing_register_version integer NOT NULL,
    provider_key text NOT NULL,
    purpose_key text NOT NULL,
    region text NOT NULL,
    eea boolean NOT NULL,
    article_28_terms_ref text NOT NULL,
    transfer_assessment_ref text,
    status text NOT NULL,
    valid_from timestamp with time zone,
    valid_until timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT processor_approvals_article_28_terms_ref_check CHECK ((btrim(article_28_terms_ref) <> ''::text)),
    CONSTRAINT processor_approvals_check CHECK ((eea OR (transfer_assessment_ref IS NOT NULL))),
    CONSTRAINT processor_approvals_check1 CHECK (((status <> 'approved'::text) OR (valid_from IS NOT NULL))),
    CONSTRAINT processor_approvals_check2 CHECK (((valid_until IS NULL) OR (valid_from IS NULL) OR (valid_until > valid_from))),
    CONSTRAINT processor_approvals_provider_key_check CHECK ((provider_key ~ '^[a-z0-9][a-z0-9_-]{1,63}$'::text)),
    CONSTRAINT processor_approvals_purpose_key_check CHECK ((purpose_key ~ '^[a-z0-9][a-z0-9_-]{1,63}$'::text)),
    CONSTRAINT processor_approvals_region_check CHECK ((btrim(region) <> ''::text)),
    CONSTRAINT processor_approvals_status_check CHECK ((status = ANY (ARRAY['pending'::text, 'approved'::text, 'suspended'::text, 'revoked'::text])))
);

CREATE TABLE control.product_lookup_cache (
    provider text NOT NULL,
    schema_version integer NOT NULL,
    gtin14 text NOT NULL,
    outcome text NOT NULL,
    candidates jsonb NOT NULL,
    retrieved_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    CONSTRAINT product_lookup_cache_candidates_check CHECK ((jsonb_typeof(candidates) = 'array'::text)),
    CONSTRAINT product_lookup_cache_check CHECK ((((outcome = 'positive'::text) AND (jsonb_array_length(candidates) > 0)) OR ((outcome = 'negative'::text) AND (jsonb_array_length(candidates) = 0)))),
    CONSTRAINT product_lookup_cache_gtin14_check CHECK ((gtin14 ~ '^[0-9]{14}$'::text)),
    CONSTRAINT product_lookup_cache_outcome_check CHECK ((outcome = ANY (ARRAY['positive'::text, 'negative'::text]))),
    CONSTRAINT product_lookup_cache_schema_version_check CHECK ((schema_version > 0))
);

CREATE TABLE control.product_lookup_fills (
    provider text NOT NULL,
    schema_version integer NOT NULL,
    gtin14 text NOT NULL,
    state text NOT NULL,
    leased_by uuid,
    lease_expires_at timestamp with time zone,
    last_error_class text,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT product_lookup_fills_check CHECK (((state = 'filling'::text) = ((leased_by IS NOT NULL) AND (lease_expires_at IS NOT NULL)))),
    CONSTRAINT product_lookup_fills_gtin14_check CHECK ((gtin14 ~ '^[0-9]{14}$'::text)),
    CONSTRAINT product_lookup_fills_last_error_class_check CHECK (((last_error_class IS NULL) OR ((length(last_error_class) >= 1) AND (length(last_error_class) <= 100)))),
    CONSTRAINT product_lookup_fills_schema_version_check CHECK ((schema_version > 0)),
    CONSTRAINT product_lookup_fills_state_check CHECK ((state = ANY (ARRAY['filling'::text, 'idle'::text, 'failed'::text])))
);

CREATE TABLE control.provider_rate_limits (
    provider text NOT NULL,
    next_allowed_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE control.retention_policy_versions (
    version integer NOT NULL,
    status text NOT NULL,
    policy jsonb NOT NULL,
    policy_digest text NOT NULL,
    controller_ref text,
    approval_ref text,
    approved_by uuid,
    approved_at timestamp with time zone,
    effective_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT retention_policy_versions_check CHECK (((status = 'approved'::text) = ((approval_ref IS NOT NULL) AND (approved_by IS NOT NULL) AND (approved_at IS NOT NULL)))),
    CONSTRAINT retention_policy_versions_check1 CHECK (((status <> 'approved'::text) OR (NOT jsonb_path_exists(policy, '$."datasets".*?(@."duration_days" == null)'::jsonpath)))),
    CONSTRAINT retention_policy_versions_policy_check CHECK ((jsonb_typeof(policy) = 'object'::text)),
    CONSTRAINT retention_policy_versions_policy_digest_check CHECK ((policy_digest ~ '^sha256:[0-9a-f]{64}$'::text)),
    CONSTRAINT retention_policy_versions_status_check CHECK ((status = ANY (ARRAY['draft'::text, 'approval_required'::text, 'approved'::text, 'retired'::text]))),
    CONSTRAINT retention_policy_versions_version_check CHECK ((version > 0))
);

CREATE TABLE control.retention_runs (
    id uuid NOT NULL,
    policy_version integer,
    operation_id uuid NOT NULL,
    dry_run boolean NOT NULL,
    state text DEFAULT 'queued'::text NOT NULL,
    evidence jsonb DEFAULT '{}'::jsonb NOT NULL,
    started_at timestamp with time zone,
    completed_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    retention_phase text DEFAULT 'invitations'::text NOT NULL,
    cutoff_at timestamp with time zone,
    invitation_high_water bigint,
    invitation_cursor bigint DEFAULT 0 NOT NULL,
    mail_high_water bigint,
    mail_cursor bigint DEFAULT 0 NOT NULL,
    operation_high_water bigint,
    operation_cursor bigint DEFAULT 0 NOT NULL,
    invitation_candidates bigint DEFAULT 0 NOT NULL,
    invitation_held bigint DEFAULT 0 NOT NULL,
    invitation_anonymized bigint DEFAULT 0 NOT NULL,
    mail_candidates bigint DEFAULT 0 NOT NULL,
    mail_held bigint DEFAULT 0 NOT NULL,
    mail_deleted bigint DEFAULT 0 NOT NULL,
    operation_candidates bigint DEFAULT 0 NOT NULL,
    operation_held bigint DEFAULT 0 NOT NULL,
    operation_redacted bigint DEFAULT 0 NOT NULL,
    CONSTRAINT retention_runs_check CHECK (((NOT dry_run) OR (state <> 'completed'::text) OR (COALESCE(((evidence ->> 'deleted_count'::text))::bigint, (0)::bigint) = 0))),
    CONSTRAINT retention_runs_check1 CHECK ((((state = 'queued'::text) AND (retention_phase <> 'complete'::text)) OR (state = 'running'::text) OR ((state = ANY (ARRAY['completed'::text, 'failed'::text, 'blocked_approval'::text])) AND (retention_phase = 'complete'::text)))),
    CONSTRAINT retention_runs_check2 CHECK ((((cutoff_at IS NULL) AND (invitation_high_water IS NULL) AND (mail_high_water IS NULL) AND (operation_high_water IS NULL) AND (invitation_cursor = 0) AND (mail_cursor = 0) AND (operation_cursor = 0)) OR ((cutoff_at IS NOT NULL) AND (invitation_high_water >= 0) AND (mail_high_water >= 0) AND (operation_high_water >= 0) AND ((invitation_cursor >= 0) AND (invitation_cursor <= invitation_high_water)) AND ((mail_cursor >= 0) AND (mail_cursor <= mail_high_water)) AND ((operation_cursor >= 0) AND (operation_cursor <= operation_high_water))))),
    CONSTRAINT retention_runs_check3 CHECK (((invitation_candidates >= 0) AND ((invitation_held >= 0) AND (invitation_held <= invitation_candidates)) AND ((invitation_anonymized >= 0) AND (invitation_anonymized <= (invitation_candidates - invitation_held))) AND (mail_candidates >= 0) AND ((mail_held >= 0) AND (mail_held <= mail_candidates)) AND ((mail_deleted >= 0) AND (mail_deleted <= (mail_candidates - mail_held))) AND (operation_candidates >= 0) AND ((operation_held >= 0) AND (operation_held <= operation_candidates)) AND ((operation_redacted >= 0) AND (operation_redacted <= (operation_candidates - operation_held))))),
    CONSTRAINT retention_runs_evidence_check CHECK ((jsonb_typeof(evidence) = 'object'::text)),
    CONSTRAINT retention_runs_retention_phase_check CHECK ((retention_phase = ANY (ARRAY['invitations'::text, 'mail-delivery'::text, 'operations'::text, 'complete'::text]))),
    CONSTRAINT retention_runs_state_check CHECK ((state = ANY (ARRAY['queued'::text, 'running'::text, 'completed'::text, 'failed'::text, 'blocked_approval'::text])))
);

CREATE TABLE control.tenant_release_adoptions (
    id uuid NOT NULL,
    workshop_id uuid NOT NULL,
    database_id uuid NOT NULL,
    release_id text NOT NULL,
    registry_version integer NOT NULL,
    state text DEFAULT 'active'::text NOT NULL,
    activated_at timestamp with time zone DEFAULT now(),
    version bigint DEFAULT 1 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT tenant_release_adoptions_registry_version_check CHECK ((registry_version > 0)),
    CONSTRAINT tenant_release_adoptions_state_check CHECK ((state = 'active'::text)),
    CONSTRAINT tenant_release_adoptions_version_check CHECK ((version > 0))
);

CREATE TABLE control.usage_counters (
    workshop_id uuid NOT NULL,
    period date NOT NULL,
    metric text NOT NULL,
    quantity bigint DEFAULT 0 NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT usage_counters_metric_check CHECK ((metric = ANY (ARRAY['azure_invoice_pages'::text, 'azure_inventory_images'::text, 'inventory_ai_images'::text]))),
    CONSTRAINT usage_counters_period_check CHECK (((date_trunc('month'::text, (period)::timestamp with time zone))::date = period)),
    CONSTRAINT usage_counters_quantity_check CHECK ((quantity >= 0))
);

CREATE TABLE control.usage_reservations (
    operation_id uuid NOT NULL,
    workshop_id uuid NOT NULL,
    metric text NOT NULL,
    quantity bigint NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT usage_reservations_metric_check CHECK ((metric = ANY (ARRAY['azure_invoice_pages'::text, 'azure_inventory_images'::text, 'inventory_ai_images'::text]))),
    CONSTRAINT usage_reservations_quantity_check CHECK ((quantity > 0))
);

CREATE TABLE control.users (
    id uuid NOT NULL,
    email text NOT NULL,
    display_name text,
    locale text DEFAULT 'en'::text NOT NULL,
    authority_epoch integer DEFAULT 1 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    disabled_at timestamp with time zone,
    audit_subject_id uuid DEFAULT gen_random_uuid() NOT NULL,
    CONSTRAINT users_authority_epoch_check CHECK ((authority_epoch > 0)),
    CONSTRAINT users_email_check CHECK (((email = lower(btrim(email))) AND (email <> ''::text))),
    CONSTRAINT users_locale_check CHECK ((locale = ANY (ARRAY['en'::text, 'fr'::text])))
);

CREATE TABLE control.webshop_domain_provider_deletion_attempts (
    domain_id uuid NOT NULL,
    provider_ref text NOT NULL,
    workshop_id uuid NOT NULL,
    hostname text NOT NULL,
    operation_id uuid NOT NULL,
    operation_attempt integer NOT NULL,
    state text DEFAULT 'observation_required'::text NOT NULL,
    observation_count integer DEFAULT 0 NOT NULL,
    delete_dispatch_count integer DEFAULT 0 NOT NULL,
    last_observation text,
    last_observation_operation_id uuid,
    last_observation_attempt integer,
    last_dispatch_operation_id uuid,
    last_dispatch_attempt integer,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT webshop_domain_provider_deletion_at_delete_dispatch_count_check CHECK (((delete_dispatch_count >= 0) AND (delete_dispatch_count <= 4))),
    CONSTRAINT webshop_domain_provider_deletion_at_last_dispatch_attempt_check CHECK (((last_dispatch_attempt IS NULL) OR (last_dispatch_attempt > 0))),
    CONSTRAINT webshop_domain_provider_deletion_attemp_observation_count_check CHECK (((observation_count >= 0) AND (observation_count <= 8))),
    CONSTRAINT webshop_domain_provider_deletion_attemp_operation_attempt_check CHECK ((operation_attempt > 0)),
    CONSTRAINT webshop_domain_provider_deletion_attempt_last_observation_check CHECK (((last_observation IS NULL) OR (last_observation = ANY (ARRAY['present'::text, 'absent'::text])))),
    CONSTRAINT webshop_domain_provider_deletion_attempts_check CHECK (((state = 'absence_confirmed'::text) = (last_observation = 'absent'::text))),
    CONSTRAINT webshop_domain_provider_deletion_attempts_check1 CHECK (((state <> 'delete_dispatched'::text) OR (last_dispatch_attempt IS NOT NULL))),
    CONSTRAINT webshop_domain_provider_deletion_attempts_check2 CHECK (((last_observation_operation_id IS NULL) = (last_observation_attempt IS NULL))),
    CONSTRAINT webshop_domain_provider_deletion_attempts_check3 CHECK (((last_dispatch_operation_id IS NULL) = (last_dispatch_attempt IS NULL))),
    CONSTRAINT webshop_domain_provider_deletion_attempts_hostname_check CHECK (((hostname = lower(hostname)) AND (length(hostname) <= 253))),
    CONSTRAINT webshop_domain_provider_deletion_attempts_provider_ref_check CHECK (((provider_ref ~ '^[A-Za-z0-9-]+$'::text) AND (length(provider_ref) <= 128))),
    CONSTRAINT webshop_domain_provider_deletion_attempts_state_check CHECK ((state = ANY (ARRAY['observation_required'::text, 'observed_present'::text, 'delete_dispatched'::text, 'absence_confirmed'::text, 'budget_exhausted'::text]))),
    CONSTRAINT webshop_domain_provider_deletion_last_observation_attempt_check CHECK (((last_observation_attempt IS NULL) OR (last_observation_attempt > 0)))
);

CREATE TABLE control.webshop_email_domains (
    id uuid NOT NULL,
    workshop_id uuid NOT NULL,
    domain_name text NOT NULL,
    sender_local_part text DEFAULT 'bonjour'::text NOT NULL,
    state text DEFAULT 'registering'::text NOT NULL,
    desired_state text DEFAULT 'active'::text NOT NULL,
    provider_ref uuid,
    webhook_ref uuid,
    provider_status text,
    dns_records jsonb DEFAULT '{}'::jsonb NOT NULL,
    verification jsonb DEFAULT '{}'::jsonb NOT NULL,
    test_outbox_id uuid,
    test_delivered_at timestamp with time zone,
    operation_id uuid,
    last_error_class text,
    last_health_checked_at timestamp with time zone,
    created_by uuid NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    disconnected_at timestamp with time zone,
    version bigint DEFAULT 1 NOT NULL,
    CONSTRAINT webshop_email_domains_check CHECK (((state <> 'active'::text) OR ((provider_ref IS NOT NULL) AND (provider_status = 'checked'::text) AND (test_delivered_at IS NOT NULL)))),
    CONSTRAINT webshop_email_domains_desired_state_check CHECK ((desired_state = ANY (ARRAY['active'::text, 'disconnected'::text]))),
    CONSTRAINT webshop_email_domains_dns_records_check CHECK ((jsonb_typeof(dns_records) = 'object'::text)),
    CONSTRAINT webshop_email_domains_domain_name_check CHECK (((domain_name = lower(domain_name)) AND ((length(domain_name) >= 4) AND (length(domain_name) <= 253)))),
    CONSTRAINT webshop_email_domains_sender_local_part_check CHECK ((sender_local_part ~ '^[a-z0-9][a-z0-9._+-]{0,63}$'::text)),
    CONSTRAINT webshop_email_domains_state_check CHECK ((state = ANY (ARRAY['registering'::text, 'dns_pending'::text, 'testing'::text, 'active'::text, 'action_required'::text, 'disconnecting'::text, 'disconnected'::text]))),
    CONSTRAINT webshop_email_domains_verification_check CHECK ((jsonb_typeof(verification) = 'object'::text))
);

CREATE TABLE control.webshop_onboarding (
    workshop_id uuid NOT NULL,
    state text DEFAULT 'not_started'::text NOT NULL,
    observation jsonb DEFAULT '{}'::jsonb NOT NULL,
    odoo_issues jsonb DEFAULT '[]'::jsonb NOT NULL,
    operation_id uuid,
    last_error_class text,
    started_at timestamp with time zone,
    last_checked_at timestamp with time zone,
    completed_at timestamp with time zone,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    version bigint DEFAULT 1 NOT NULL,
    CONSTRAINT webshop_onboarding_check CHECK (((state = 'completed'::text) = (completed_at IS NOT NULL))),
    CONSTRAINT webshop_onboarding_observation_check CHECK ((jsonb_typeof(observation) = 'object'::text)),
    CONSTRAINT webshop_onboarding_odoo_issues_check CHECK ((jsonb_typeof(odoo_issues) = 'array'::text)),
    CONSTRAINT webshop_onboarding_state_check CHECK ((state = ANY (ARRAY['not_started'::text, 'in_progress'::text, 'ready'::text, 'completed'::text, 'action_required'::text]))),
    CONSTRAINT webshop_onboarding_version_check CHECK ((version > 0))
);

CREATE TABLE control.worker_heartbeats (
    worker_id text NOT NULL,
    queue text NOT NULL,
    release_id text NOT NULL,
    started_at timestamp with time zone DEFAULT now() NOT NULL,
    last_heartbeat_at timestamp with time zone DEFAULT now() NOT NULL,
    active_operation_id uuid,
    shutdown_at timestamp with time zone,
    CONSTRAINT worker_heartbeats_check CHECK (((shutdown_at IS NULL) OR (shutdown_at >= started_at))),
    CONSTRAINT worker_heartbeats_queue_check CHECK (((length(queue) >= 1) AND (length(queue) <= 100))),
    CONSTRAINT worker_heartbeats_release_id_check CHECK (((length(release_id) >= 1) AND (length(release_id) <= 200))),
    CONSTRAINT worker_heartbeats_worker_id_check CHECK (((length(worker_id) >= 1) AND (length(worker_id) <= 200)))
);

CREATE TABLE control.workshop_deletions (
    workshop_id uuid NOT NULL,
    state text DEFAULT 'scheduled'::text NOT NULL,
    previous_status text NOT NULL,
    requested_by uuid NOT NULL,
    operation_id uuid NOT NULL,
    final_recovery_point_id uuid NOT NULL,
    requested_at timestamp with time zone DEFAULT now() NOT NULL,
    quarantined_at timestamp with time zone,
    purge_after timestamp with time zone NOT NULL,
    failure_class text,
    CONSTRAINT workshop_deletions_check CHECK ((purge_after > requested_at)),
    CONSTRAINT workshop_deletions_check1 CHECK (((state = 'retained'::text) = (quarantined_at IS NOT NULL))),
    CONSTRAINT workshop_deletions_previous_status_check CHECK ((previous_status = ANY (ARRAY['provisioning'::text, 'trial'::text, 'active'::text, 'past_due'::text, 'restricted'::text, 'suspended'::text]))),
    CONSTRAINT workshop_deletions_state_check CHECK ((state = ANY (ARRAY['scheduled'::text, 'quarantining'::text, 'retained'::text, 'failed'::text])))
);

CREATE TABLE control.workshop_recovery_components (
    recovery_point_id uuid NOT NULL,
    component text NOT NULL,
    object_key text NOT NULL,
    size_bytes bigint NOT NULL,
    digest text NOT NULL,
    plaintext_digest text,
    state text DEFAULT 'verified'::text NOT NULL,
    verified_at timestamp with time zone,
    workshop_id uuid NOT NULL,
    CONSTRAINT workshop_recovery_components_check CHECK (((state <> 'verified'::text) OR (verified_at IS NOT NULL))),
    CONSTRAINT workshop_recovery_components_component_check CHECK ((component = ANY (ARRAY['odoo-database'::text, 'odoo-filestore'::text, 'paperless-database'::text, 'paperless-data'::text, 'paperless-media'::text, 'paperless-consume'::text, 'manifest'::text, 'commit-marker'::text, 'portable-archive'::text]))),
    CONSTRAINT workshop_recovery_components_digest_check CHECK ((digest ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT workshop_recovery_components_object_key_check CHECK ((btrim(object_key) <> ''::text)),
    CONSTRAINT workshop_recovery_components_plaintext_digest_check CHECK (((plaintext_digest IS NULL) OR (plaintext_digest ~ '^[0-9a-f]{64}$'::text))),
    CONSTRAINT workshop_recovery_components_size_bytes_check CHECK ((size_bytes >= 0)),
    CONSTRAINT workshop_recovery_components_state_check CHECK ((state = ANY (ARRAY['uploading'::text, 'verified'::text, 'failed'::text])))
);

CREATE TABLE control.workshop_recovery_points (
    id uuid NOT NULL,
    workshop_id uuid NOT NULL,
    database_id uuid NOT NULL,
    operation_id uuid,
    kind text NOT NULL,
    label text NOT NULL,
    state text DEFAULT 'queued'::text NOT NULL,
    storage_ref text,
    size_bytes bigint,
    requested_by uuid NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    ready_at timestamp with time zone,
    expires_at timestamp with time zone,
    component_scope text[] DEFAULT ARRAY['odoo'::text] NOT NULL,
    format_version text DEFAULT 'mb-workshop-recovery-v2'::text NOT NULL,
    storage_location text DEFAULT 'local'::text NOT NULL,
    object_prefix text,
    manifest_digest text,
    encryption_key_id text,
    source_release text,
    paperless_version text,
    verification_state text DEFAULT 'pending'::text NOT NULL,
    verified_at timestamp with time zone,
    archive_object_key text,
    archive_size_bytes bigint,
    archive_digest text,
    CONSTRAINT odoo_recovery_points_check CHECK (((state <> 'ready'::text) OR (ready_at IS NOT NULL))),
    CONSTRAINT odoo_recovery_points_check1 CHECK (((expires_at IS NULL) OR (expires_at > created_at))),
    CONSTRAINT odoo_recovery_points_kind_check CHECK ((kind = ANY (ARRAY['snapshot'::text, 'backup'::text]))),
    CONSTRAINT odoo_recovery_points_label_check CHECK ((btrim(label) <> ''::text)),
    CONSTRAINT odoo_recovery_points_size_bytes_check CHECK (((size_bytes IS NULL) OR (size_bytes >= 0))),
    CONSTRAINT odoo_recovery_points_state_check CHECK ((state = ANY (ARRAY['queued'::text, 'creating'::text, 'ready'::text, 'failed'::text, 'expired'::text, 'deleted'::text]))),
    CONSTRAINT workshop_recovery_points_archive_digest_check CHECK (((archive_digest IS NULL) OR (archive_digest ~ '^[0-9a-f]{64}$'::text))),
    CONSTRAINT workshop_recovery_points_archive_size_bytes_check CHECK ((archive_size_bytes >= 0)),
    CONSTRAINT workshop_recovery_points_component_scope_check CHECK (((cardinality(component_scope) > 0) AND (component_scope @> ARRAY['odoo'::text]) AND (component_scope <@ ARRAY['odoo'::text, 'paperless'::text]))),
    CONSTRAINT workshop_recovery_points_format_version_check CHECK ((format_version = 'mb-workshop-recovery-v2'::text)),
    CONSTRAINT workshop_recovery_points_manifest_digest_check CHECK (((manifest_digest IS NULL) OR (manifest_digest ~ '^[0-9a-f]{64}$'::text))),
    CONSTRAINT workshop_recovery_points_storage_location_check CHECK ((storage_location = ANY (ARRAY['local'::text, 's3'::text]))),
    CONSTRAINT workshop_recovery_points_verification_state_check CHECK ((verification_state = ANY (ARRAY['pending'::text, 'verified'::text, 'failed'::text]))),
    CONSTRAINT workshop_recovery_points_verified_check CHECK (((verification_state <> 'verified'::text) OR (verified_at IS NOT NULL)))
);

CREATE TABLE control.workshop_recovery_rehearsals (
    id uuid NOT NULL,
    recovery_point_id uuid NOT NULL,
    workshop_id uuid NOT NULL,
    state text NOT NULL,
    started_at timestamp with time zone DEFAULT now() NOT NULL,
    finished_at timestamp with time zone,
    safe_error text,
    attempt integer DEFAULT 1 NOT NULL,
    max_attempts integer DEFAULT 6 NOT NULL,
    next_attempt_at timestamp with time zone,
    lease_owner uuid,
    lease_token uuid,
    lease_expires_at timestamp with time zone,
    CONSTRAINT workshop_recovery_rehearsals_attempt_check CHECK (((attempt >= 1) AND ((max_attempts >= 1) AND (max_attempts <= 20)) AND (attempt <= max_attempts))),
    CONSTRAINT workshop_recovery_rehearsals_check CHECK (((state = 'running'::text) OR (finished_at IS NOT NULL))),
    CONSTRAINT workshop_recovery_rehearsals_lease_check CHECK ((((state = 'running'::text) AND (finished_at IS NULL) AND (next_attempt_at IS NULL) AND (lease_owner IS NOT NULL) AND (lease_token IS NOT NULL) AND (lease_expires_at IS NOT NULL)) OR ((state <> 'running'::text) AND (finished_at IS NOT NULL) AND (lease_owner IS NULL) AND (lease_token IS NULL) AND (lease_expires_at IS NULL)))),
    CONSTRAINT workshop_recovery_rehearsals_state_check CHECK ((state = ANY (ARRAY['running'::text, 'succeeded'::text, 'failed'::text])))
);

ALTER TABLE ONLY control.application_releases
    ADD CONSTRAINT application_releases_pkey PRIMARY KEY (id);

ALTER TABLE ONLY control.application_releases
    ADD CONSTRAINT application_releases_publication_idempotency_key_key UNIQUE (publication_idempotency_key);

ALTER TABLE ONLY control.audit_events
    ADD CONSTRAINT audit_events_pkey PRIMARY KEY (id);

ALTER TABLE ONLY control.capability_registry_entries
    ADD CONSTRAINT capability_registry_entries_pkey PRIMARY KEY (registry_version, capability_key);

ALTER TABLE ONLY control.capability_registry_versions
    ADD CONSTRAINT capability_registry_versions_pkey PRIMARY KEY (version);

ALTER TABLE ONLY control.carrier_secrets
    ADD CONSTRAINT carrier_secrets_pkey PRIMARY KEY (id);

ALTER TABLE ONLY control.carrier_secrets
    ADD CONSTRAINT carrier_secrets_secret_ref_key UNIQUE (secret_ref);

ALTER TABLE ONLY control.carrier_secrets
    ADD CONSTRAINT carrier_secrets_workshop_id_provider_environment_company_id_key UNIQUE (workshop_id, provider, environment, company_id, carrier_id);

ALTER TABLE ONLY control.commands
    ADD CONSTRAINT commands_actor_user_id_scope_command_kind_idempotency_key_key UNIQUE (actor_user_id, scope, command_kind, idempotency_key);

ALTER TABLE ONLY control.commands
    ADD CONSTRAINT commands_pkey PRIMARY KEY (id);

ALTER TABLE ONLY control.data_subject_exports
    ADD CONSTRAINT data_subject_exports_data_subject_request_id_key UNIQUE (data_subject_request_id);

ALTER TABLE ONLY control.data_subject_exports
    ADD CONSTRAINT data_subject_exports_pkey PRIMARY KEY (id);

ALTER TABLE ONLY control.data_subject_processor_tasks
    ADD CONSTRAINT data_subject_processor_tasks_data_subject_request_id_proces_key UNIQUE (data_subject_request_id, processor_key, action);

ALTER TABLE ONLY control.data_subject_processor_tasks
    ADD CONSTRAINT data_subject_processor_tasks_pkey PRIMARY KEY (id);

ALTER TABLE ONLY control.data_subject_requests
    ADD CONSTRAINT data_subject_requests_pkey PRIMARY KEY (id);

ALTER TABLE ONLY control.deployment_driver_operations
    ADD CONSTRAINT deployment_driver_operations_id_key UNIQUE (id);

ALTER TABLE ONLY control.deployment_driver_operations
    ADD CONSTRAINT deployment_driver_operations_route_binding_key UNIQUE (id, workshop_id, route_generation, route_projection_digest, route_fence_token);

ALTER TABLE ONLY control.deployment_driver_operations
    ADD CONSTRAINT deployment_driver_operations_scope_key UNIQUE NULLS NOT DISTINCT (workshop_id, action, idempotency_key);

ALTER TABLE ONLY control.email_delivery_events
    ADD CONSTRAINT email_delivery_events_event_tenant_key UNIQUE (event_id, workshop_id);

ALTER TABLE ONLY control.email_delivery_events
    ADD CONSTRAINT email_delivery_events_pkey PRIMARY KEY (event_id);

ALTER TABLE ONLY control.email_suppressions
    ADD CONSTRAINT email_suppressions_pkey PRIMARY KEY (workshop_id, recipient);

ALTER TABLE ONLY control.entitlements
    ADD CONSTRAINT entitlements_pkey PRIMARY KEY (workshop_id);

ALTER TABLE ONLY control.erasure_restore_replays
    ADD CONSTRAINT erasure_restore_replays_pkey PRIMARY KEY (id);

ALTER TABLE ONLY control.erasure_restore_replays
    ADD CONSTRAINT erasure_restore_replays_tombstone_id_recovery_point_id_key UNIQUE (tombstone_id, recovery_point_id);

ALTER TABLE ONLY control.erasure_subject_lookups
    ADD CONSTRAINT erasure_subject_lookups_pkey PRIMARY KEY (tombstone_id);

ALTER TABLE ONLY control.erasure_tombstones
    ADD CONSTRAINT erasure_tombstones_id_workshop_id_key UNIQUE (id, workshop_id);

ALTER TABLE ONLY control.erasure_tombstones
    ADD CONSTRAINT erasure_tombstones_pkey PRIMARY KEY (id);

ALTER TABLE ONLY control.erasure_tombstones
    ADD CONSTRAINT erasure_tombstones_sequence_key UNIQUE (sequence);

ALTER TABLE ONLY control.external_identities
    ADD CONSTRAINT external_identities_issuer_subject_key UNIQUE (issuer, subject);

ALTER TABLE ONLY control.external_identities
    ADD CONSTRAINT external_identities_pkey PRIMARY KEY (id);

ALTER TABLE ONLY control.external_identities
    ADD CONSTRAINT external_identities_user_id_key UNIQUE (user_id);

ALTER TABLE ONLY control.invitations
    ADD CONSTRAINT invitations_id_workshop_email_key UNIQUE (id, workshop_id, email);

ALTER TABLE ONLY control.invitations
    ADD CONSTRAINT invitations_pkey PRIMARY KEY (id);

ALTER TABLE ONLY control.invitations
    ADD CONSTRAINT invitations_retention_sequence_key UNIQUE (retention_sequence);

ALTER TABLE ONLY control.invitations
    ADD CONSTRAINT invitations_token_hash_key UNIQUE (token_hash);

ALTER TABLE ONLY control.legal_holds
    ADD CONSTRAINT legal_holds_pkey PRIMARY KEY (id);

ALTER TABLE ONLY control.membership_targets
    ADD CONSTRAINT membership_targets_pkey PRIMARY KEY (workshop_id, user_id, target);

ALTER TABLE ONLY control.memberships
    ADD CONSTRAINT memberships_pkey PRIMARY KEY (workshop_id, user_id);

ALTER TABLE ONLY control.odoo_databases
    ADD CONSTRAINT odoo_databases_database_ref_key UNIQUE (database_ref);

ALTER TABLE ONLY control.odoo_databases
    ADD CONSTRAINT odoo_databases_id_workshop_id_key UNIQUE (id, workshop_id);

ALTER TABLE ONLY control.odoo_databases
    ADD CONSTRAINT odoo_databases_pkey PRIMARY KEY (id);

ALTER TABLE ONLY control.odoo_databases
    ADD CONSTRAINT odoo_databases_public_hostname_key UNIQUE (public_hostname);

ALTER TABLE ONLY control.workshop_recovery_points
    ADD CONSTRAINT odoo_recovery_points_pkey PRIMARY KEY (id);

ALTER TABLE ONLY control.operations
    ADD CONSTRAINT operations_id_workshop_id_key UNIQUE (id, workshop_id);

ALTER TABLE ONLY control.operations
    ADD CONSTRAINT operations_kind_requested_by_idempotency_key_key UNIQUE NULLS NOT DISTINCT (kind, requested_by, idempotency_key);

ALTER TABLE ONLY control.operations
    ADD CONSTRAINT operations_pkey PRIMARY KEY (id);

ALTER TABLE ONLY control.operations
    ADD CONSTRAINT operations_retention_sequence_key UNIQUE (retention_sequence);

ALTER TABLE ONLY control.outbox
    ADD CONSTRAINT outbox_id_workshop_key UNIQUE (id, workshop_id);

ALTER TABLE ONLY control.outbox
    ADD CONSTRAINT outbox_invitation_generation_unique UNIQUE (invitation_id, token_generation);

ALTER TABLE ONLY control.outbox
    ADD CONSTRAINT outbox_pkey PRIMARY KEY (id);

ALTER TABLE ONLY control.outbox
    ADD CONSTRAINT outbox_provider_message_id_key UNIQUE (provider_message_id);

ALTER TABLE ONLY control.outbox
    ADD CONSTRAINT outbox_retention_sequence_key UNIQUE (retention_sequence);

ALTER TABLE ONLY control.ownership_transfers
    ADD CONSTRAINT ownership_transfers_from_user_id_idempotency_key_key UNIQUE (from_user_id, idempotency_key);

ALTER TABLE ONLY control.ownership_transfers
    ADD CONSTRAINT ownership_transfers_pkey PRIMARY KEY (id);

ALTER TABLE ONLY control.periodic_admission_cursors
    ADD CONSTRAINT periodic_admission_cursors_pkey PRIMARY KEY (workflow);

ALTER TABLE ONLY control.platform_authority_state
    ADD CONSTRAINT platform_authority_state_pkey PRIMARY KEY (singleton);

ALTER TABLE ONLY control.platform_role_assignments
    ADD CONSTRAINT platform_role_assignments_pkey PRIMARY KEY (id);

ALTER TABLE ONLY control.privacy_export_cleanup_lease
    ADD CONSTRAINT privacy_export_cleanup_lease_pkey PRIMARY KEY (singleton);

ALTER TABLE ONLY control.privacy_incidents
    ADD CONSTRAINT privacy_incidents_pkey PRIMARY KEY (id);

ALTER TABLE ONLY control.privacy_platform_state
    ADD CONSTRAINT privacy_platform_state_pkey PRIMARY KEY (singleton);

ALTER TABLE ONLY control.processing_holds
    ADD CONSTRAINT processing_holds_pkey PRIMARY KEY (id);

ALTER TABLE ONLY control.processing_register_versions
    ADD CONSTRAINT processing_register_versions_pkey PRIMARY KEY (version);

ALTER TABLE ONLY control.processing_register_versions
    ADD CONSTRAINT processing_register_versions_register_digest_key UNIQUE (register_digest);

ALTER TABLE ONLY control.processor_approvals
    ADD CONSTRAINT processor_approvals_pkey PRIMARY KEY (id);

ALTER TABLE ONLY control.processor_approvals
    ADD CONSTRAINT processor_approvals_processing_register_version_provider_ke_key UNIQUE (processing_register_version, provider_key, purpose_key);

ALTER TABLE ONLY control.product_lookup_cache
    ADD CONSTRAINT product_lookup_cache_pkey PRIMARY KEY (provider, schema_version, gtin14);

ALTER TABLE ONLY control.product_lookup_fills
    ADD CONSTRAINT product_lookup_fills_pkey PRIMARY KEY (provider, schema_version, gtin14);

ALTER TABLE ONLY control.provider_rate_limits
    ADD CONSTRAINT provider_rate_limits_pkey PRIMARY KEY (provider);

ALTER TABLE ONLY control.retention_policy_versions
    ADD CONSTRAINT retention_policy_versions_pkey PRIMARY KEY (version);

ALTER TABLE ONLY control.retention_policy_versions
    ADD CONSTRAINT retention_policy_versions_policy_digest_key UNIQUE (policy_digest);

ALTER TABLE ONLY control.retention_runs
    ADD CONSTRAINT retention_runs_operation_id_key UNIQUE (operation_id);

ALTER TABLE ONLY control.retention_runs
    ADD CONSTRAINT retention_runs_pkey PRIMARY KEY (id);

ALTER TABLE ONLY control.service_instances
    ADD CONSTRAINT service_instances_id_workshop_id_key UNIQUE (id, workshop_id);

ALTER TABLE ONLY control.service_instances
    ADD CONSTRAINT service_instances_pkey PRIMARY KEY (id);

ALTER TABLE ONLY control.service_instances
    ADD CONSTRAINT service_instances_workshop_id_service_key UNIQUE (workshop_id, service);

ALTER TABLE ONLY control.tenant_release_adoptions
    ADD CONSTRAINT tenant_release_adoptions_pkey PRIMARY KEY (id);

ALTER TABLE ONLY control.usage_counters
    ADD CONSTRAINT usage_counters_pkey PRIMARY KEY (workshop_id, period, metric);

ALTER TABLE ONLY control.usage_reservations
    ADD CONSTRAINT usage_reservations_pkey PRIMARY KEY (operation_id, metric);

ALTER TABLE ONLY control.users
    ADD CONSTRAINT users_audit_subject_unique UNIQUE (audit_subject_id);

ALTER TABLE ONLY control.users
    ADD CONSTRAINT users_email_key UNIQUE (email);

ALTER TABLE ONLY control.users
    ADD CONSTRAINT users_pkey PRIMARY KEY (id);

ALTER TABLE ONLY control.webshop_domain_provider_deletion_attempts
    ADD CONSTRAINT webshop_domain_provider_deletion_attempts_pkey PRIMARY KEY (domain_id, provider_ref);

ALTER TABLE ONLY control.webshop_domains
    ADD CONSTRAINT webshop_domains_id_workshop_id_key UNIQUE (id, workshop_id);

ALTER TABLE ONLY control.webshop_domains
    ADD CONSTRAINT webshop_domains_pkey PRIMARY KEY (id);

ALTER TABLE ONLY control.webshop_domains
    ADD CONSTRAINT webshop_domains_verification_value_key UNIQUE (verification_value);

ALTER TABLE ONLY control.webshop_email_domains
    ADD CONSTRAINT webshop_email_domains_domain_name_key UNIQUE (domain_name);

ALTER TABLE ONLY control.webshop_email_domains
    ADD CONSTRAINT webshop_email_domains_pkey PRIMARY KEY (id);

ALTER TABLE ONLY control.webshop_onboarding
    ADD CONSTRAINT webshop_onboarding_pkey PRIMARY KEY (workshop_id);

ALTER TABLE ONLY control.worker_heartbeats
    ADD CONSTRAINT worker_heartbeats_pkey PRIMARY KEY (worker_id);

ALTER TABLE ONLY control.workshop_deletions
    ADD CONSTRAINT workshop_deletions_final_recovery_point_id_key UNIQUE (final_recovery_point_id);

ALTER TABLE ONLY control.workshop_deletions
    ADD CONSTRAINT workshop_deletions_operation_id_key UNIQUE (operation_id);

ALTER TABLE ONLY control.workshop_deletions
    ADD CONSTRAINT workshop_deletions_pkey PRIMARY KEY (workshop_id);

ALTER TABLE ONLY control.workshop_modules
    ADD CONSTRAINT workshop_modules_pkey PRIMARY KEY (workshop_id, module_key);

ALTER TABLE ONLY control.workshop_recovery_components
    ADD CONSTRAINT workshop_recovery_components_pkey PRIMARY KEY (recovery_point_id, component);

ALTER TABLE ONLY control.workshop_recovery_points
    ADD CONSTRAINT workshop_recovery_points_id_workshop_id_key UNIQUE (id, workshop_id);

ALTER TABLE ONLY control.workshop_recovery_rehearsals
    ADD CONSTRAINT workshop_recovery_rehearsals_pkey PRIMARY KEY (id);

ALTER TABLE ONLY control.workshop_routes
    ADD CONSTRAINT workshop_routes_pkey PRIMARY KEY (workshop_id);

ALTER TABLE ONLY control.workshops
    ADD CONSTRAINT workshops_pkey PRIMARY KEY (id);

ALTER TABLE ONLY control.workshops
    ADD CONSTRAINT workshops_slug_key UNIQUE (slug);

CREATE UNIQUE INDEX application_release_one_active ON control.application_releases USING btree (status) WHERE (status = 'active'::text);

CREATE UNIQUE INDEX application_releases_one_active ON control.application_releases USING btree ((true)) WHERE (status = 'active'::text);

CREATE UNIQUE INDEX application_releases_one_upgrading ON control.application_releases USING btree ((true)) WHERE (status = 'upgrading'::text);

CREATE INDEX audit_events_actor_subject ON control.audit_events USING btree (actor_audit_subject_id, created_at DESC);

CREATE INDEX audit_events_created ON control.audit_events USING btree (created_at DESC, id DESC);

CREATE UNIQUE INDEX capability_registry_one_active ON control.capability_registry_versions USING btree (active) WHERE active;

CREATE INDEX carrier_secrets_workshop ON control.carrier_secrets USING btree (workshop_id, state, provider);

CREATE INDEX commands_created ON control.commands USING btree (created_at DESC, id DESC);

CREATE INDEX data_subject_exports_terminal_file_artifacts ON control.data_subject_exports USING btree (id) WHERE ((state = ANY (ARRAY['consumed'::text, 'expired'::text, 'revoked'::text])) AND (storage_ref ~~ 'file:%.aead'::text));

CREATE INDEX data_subject_requests_due ON control.data_subject_requests USING btree (COALESCE(extended_due_at, due_at)) WHERE (status <> ALL (ARRAY['completed'::text, 'refused'::text, 'cancelled'::text]));

CREATE INDEX deployment_driver_operations_workshop ON control.deployment_driver_operations USING btree (workshop_id, created_at DESC);

CREATE UNIQUE INDEX deployment_driver_release_target ON control.deployment_driver_operations USING btree (target_key) WHERE ((action = 'release'::text) AND (target_key IS NOT NULL));

CREATE UNIQUE INDEX deployment_driver_route_projection_target ON control.deployment_driver_operations USING btree (workshop_id, route_generation, route_projection_digest) WHERE (route_generation IS NOT NULL);

CREATE INDEX email_delivery_events_outbox_occurred ON control.email_delivery_events USING btree (outbox_id, occurred_at DESC);

CREATE UNIQUE INDEX erasure_tombstone_request_scope ON control.erasure_tombstones USING btree (source_request_id, COALESCE(workshop_id, '00000000-0000-0000-0000-000000000000'::uuid));

CREATE UNIQUE INDEX invitations_one_pending ON control.invitations USING btree (workshop_id, email) WHERE ((accepted_at IS NULL) AND (revoked_at IS NULL));

CREATE UNIQUE INDEX odoo_databases_one_primary ON control.odoo_databases USING btree (workshop_id) WHERE ((kind = 'primary'::text) AND (deleted_at IS NULL));

CREATE INDEX operations_due ON control.operations USING btree (queue, next_attempt_at, created_at) WHERE (state = ANY (ARRAY['pending'::text, 'in_flight'::text, 'awaiting_reconciliation'::text]));

CREATE INDEX outbox_workshop_delivery_state ON control.outbox USING btree (workshop_id, delivery_state, created_at DESC) WHERE (workshop_id IS NOT NULL);

CREATE UNIQUE INDEX outbox_workshop_source_unique ON control.outbox USING btree (workshop_id, source_key) WHERE (source_key IS NOT NULL);

CREATE INDEX platform_role_assignments_active_user ON control.platform_role_assignments USING btree (user_id, role) WHERE (revoked_at IS NULL);

CREATE UNIQUE INDEX platform_role_assignments_one_active_role ON control.platform_role_assignments USING btree (user_id, role) WHERE (revoked_at IS NULL);

CREATE UNIQUE INDEX processing_hold_active_subject_scope ON control.processing_holds USING btree (subject_user_id, COALESCE(workshop_id, '00000000-0000-0000-0000-000000000000'::uuid)) WHERE active;

CREATE INDEX product_lookup_cache_expiry_idx ON control.product_lookup_cache USING btree (expires_at);

CREATE INDEX product_lookup_fills_expired ON control.product_lookup_fills USING btree (lease_expires_at) WHERE (state = 'filling'::text);

CREATE UNIQUE INDEX tenant_release_one_active ON control.tenant_release_adoptions USING btree (workshop_id, database_id) WHERE (state = 'active'::text);

CREATE INDEX webshop_domain_provider_deletion_operation ON control.webshop_domain_provider_deletion_attempts USING btree (operation_id, operation_attempt);

CREATE UNIQUE INDEX webshop_domains_live_hostname_unique ON control.webshop_domains USING btree (hostname) WHERE (state <> 'disconnected'::text);

CREATE UNIQUE INDEX webshop_domains_one_canonical ON control.webshop_domains USING btree (workshop_id) WHERE (canonical AND (state <> 'disconnected'::text));

CREATE INDEX webshop_domains_workshop ON control.webshop_domains USING btree (workshop_id, state, created_at);

CREATE UNIQUE INDEX webshop_email_domains_one_active ON control.webshop_email_domains USING btree (workshop_id) WHERE ((state = 'active'::text) AND (desired_state = 'active'::text));

CREATE INDEX webshop_email_domains_reconcile ON control.webshop_email_domains USING btree (state, desired_state, updated_at);

CREATE INDEX worker_heartbeats_freshness ON control.worker_heartbeats USING btree (queue, last_heartbeat_at DESC) WHERE (shutdown_at IS NULL);

CREATE UNIQUE INDEX workshop_recovery_operation_database ON control.workshop_recovery_points USING btree (operation_id, database_id) WHERE (operation_id IS NOT NULL);

CREATE INDEX workshop_recovery_points_workshop ON control.workshop_recovery_points USING btree (workshop_id, created_at DESC);

CREATE INDEX workshop_recovery_rehearsals_due ON control.workshop_recovery_rehearsals USING btree (workshop_id, started_at DESC);

CREATE UNIQUE INDEX workshop_recovery_rehearsals_one_running_per_workshop ON control.workshop_recovery_rehearsals USING btree (workshop_id) WHERE (state = 'running'::text);

CREATE INDEX workshop_recovery_rehearsals_retry_claims ON control.workshop_recovery_rehearsals USING btree (next_attempt_at) WHERE ((state = 'failed'::text) AND (next_attempt_at IS NOT NULL));

CREATE TRIGGER audit_events_append_only BEFORE DELETE OR UPDATE ON control.audit_events FOR EACH ROW EXECUTE FUNCTION control.reject_audit_mutation();

CREATE TRIGGER data_subject_request_transition BEFORE UPDATE ON control.data_subject_requests FOR EACH ROW EXECUTE FUNCTION control.validate_data_subject_request_transition();

CREATE TRIGGER invitations_retention_sequence_insert BEFORE INSERT ON control.invitations FOR EACH ROW EXECUTE FUNCTION control.maintain_retention_sequence('control.invitations_retention_sequence');

CREATE TRIGGER invitations_retention_sequence_update BEFORE UPDATE OF retention_sequence ON control.invitations FOR EACH ROW EXECUTE FUNCTION control.maintain_retention_sequence();

CREATE TRIGGER legal_hold_update BEFORE UPDATE ON control.legal_holds FOR EACH ROW EXECUTE FUNCTION control.validate_legal_hold_update();

CREATE CONSTRAINT TRIGGER memberships_keep_owner AFTER INSERT OR DELETE OR UPDATE ON control.memberships DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION control.assert_last_owner();

CREATE TRIGGER operations_retention_sequence_insert BEFORE INSERT ON control.operations FOR EACH ROW EXECUTE FUNCTION control.maintain_retention_sequence('control.operations_retention_sequence');

CREATE TRIGGER operations_retention_sequence_update BEFORE UPDATE OF retention_sequence ON control.operations FOR EACH ROW EXECUTE FUNCTION control.maintain_retention_sequence();

CREATE TRIGGER operations_subject_processing_hold BEFORE INSERT ON control.operations FOR EACH ROW EXECUTE FUNCTION control.enforce_subject_processing_hold();

CREATE TRIGGER outbox_retention_sequence_insert BEFORE INSERT ON control.outbox FOR EACH ROW EXECUTE FUNCTION control.maintain_retention_sequence('control.outbox_retention_sequence');

CREATE TRIGGER outbox_retention_sequence_update BEFORE UPDATE OF retention_sequence ON control.outbox FOR EACH ROW EXECUTE FUNCTION control.maintain_retention_sequence();

CREATE CONSTRAINT TRIGGER platform_requires_technical_admin AFTER INSERT OR UPDATE ON control.platform_role_assignments DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION control.require_technical_admin();

CREATE TRIGGER platform_role_assignment_update BEFORE UPDATE ON control.platform_role_assignments FOR EACH ROW EXECUTE FUNCTION control.validate_platform_role_update();

CREATE TRIGGER privacy_incident_deadline BEFORE INSERT OR UPDATE OF controller_awareness_at ON control.privacy_incidents FOR EACH ROW EXECUTE FUNCTION control.set_privacy_incident_deadline();

CREATE TRIGGER privacy_incident_update BEFORE UPDATE ON control.privacy_incidents FOR EACH ROW EXECUTE FUNCTION control.validate_privacy_incident_update();

CREATE TRIGGER privacy_platform_state_update BEFORE UPDATE ON control.privacy_platform_state FOR EACH ROW EXECUTE FUNCTION control.validate_privacy_platform_state();

CREATE TRIGGER processor_task_update BEFORE UPDATE ON control.data_subject_processor_tasks FOR EACH ROW EXECUTE FUNCTION control.validate_processor_task_update();

CREATE TRIGGER workshop_module_update BEFORE UPDATE ON control.workshop_modules FOR EACH ROW EXECUTE FUNCTION control.validate_workshop_module_update();

ALTER TABLE ONLY control.application_releases
    ADD CONSTRAINT application_releases_registry_fk FOREIGN KEY (capability_registry_version) REFERENCES control.capability_registry_versions(version) ON DELETE RESTRICT;

ALTER TABLE ONLY control.audit_events
    ADD CONSTRAINT audit_events_workshop_id_fkey FOREIGN KEY (workshop_id) REFERENCES control.workshops(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.capability_registry_entries
    ADD CONSTRAINT capability_registry_entries_registry_version_fkey FOREIGN KEY (registry_version) REFERENCES control.capability_registry_versions(version) ON DELETE RESTRICT;

ALTER TABLE ONLY control.carrier_secrets
    ADD CONSTRAINT carrier_secrets_created_by_fkey FOREIGN KEY (created_by) REFERENCES control.users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.carrier_secrets
    ADD CONSTRAINT carrier_secrets_workshop_id_fkey FOREIGN KEY (workshop_id) REFERENCES control.workshops(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.commands
    ADD CONSTRAINT commands_actor_user_id_fkey FOREIGN KEY (actor_user_id) REFERENCES control.users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.commands
    ADD CONSTRAINT commands_operation_id_fkey FOREIGN KEY (operation_id) REFERENCES control.operations(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.data_subject_exports
    ADD CONSTRAINT data_subject_exports_data_subject_request_id_fkey FOREIGN KEY (data_subject_request_id) REFERENCES control.data_subject_requests(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.data_subject_processor_tasks
    ADD CONSTRAINT data_subject_processor_tasks_data_subject_request_id_fkey FOREIGN KEY (data_subject_request_id) REFERENCES control.data_subject_requests(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.data_subject_requests
    ADD CONSTRAINT data_subject_requests_approver_user_id_fkey FOREIGN KEY (approver_user_id) REFERENCES control.users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.data_subject_requests
    ADD CONSTRAINT data_subject_requests_operation_id_fkey FOREIGN KEY (operation_id) REFERENCES control.operations(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.data_subject_requests
    ADD CONSTRAINT data_subject_requests_subject_user_id_fkey FOREIGN KEY (subject_user_id) REFERENCES control.users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.deployment_driver_operations
    ADD CONSTRAINT deployment_driver_operations_control_operation_id_fkey FOREIGN KEY (control_operation_id) REFERENCES control.operations(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.deployment_driver_operations
    ADD CONSTRAINT deployment_driver_operations_workshop_id_fkey FOREIGN KEY (workshop_id) REFERENCES control.workshops(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.email_delivery_events
    ADD CONSTRAINT email_delivery_events_outbox_tenant_fkey FOREIGN KEY (outbox_id, workshop_id) REFERENCES control.outbox(id, workshop_id) ON DELETE CASCADE;

ALTER TABLE ONLY control.email_suppressions
    ADD CONSTRAINT email_suppressions_source_event_tenant_fkey FOREIGN KEY (source_event_id, workshop_id) REFERENCES control.email_delivery_events(event_id, workshop_id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.email_suppressions
    ADD CONSTRAINT email_suppressions_workshop_id_fkey FOREIGN KEY (workshop_id) REFERENCES control.workshops(id) ON DELETE CASCADE;

ALTER TABLE ONLY control.entitlements
    ADD CONSTRAINT entitlements_workshop_id_fkey FOREIGN KEY (workshop_id) REFERENCES control.workshops(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.erasure_restore_replays
    ADD CONSTRAINT erasure_restore_replays_operation_workshop_fkey FOREIGN KEY (operation_id, workshop_id) REFERENCES control.operations(id, workshop_id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.erasure_restore_replays
    ADD CONSTRAINT erasure_restore_replays_recovery_workshop_fkey FOREIGN KEY (recovery_point_id, workshop_id) REFERENCES control.workshop_recovery_points(id, workshop_id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.erasure_restore_replays
    ADD CONSTRAINT erasure_restore_replays_tombstone_workshop_fkey FOREIGN KEY (tombstone_id, workshop_id) REFERENCES control.erasure_tombstones(id, workshop_id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.erasure_subject_lookups
    ADD CONSTRAINT erasure_subject_lookups_tombstone_id_fkey FOREIGN KEY (tombstone_id) REFERENCES control.erasure_tombstones(id) ON DELETE CASCADE;

ALTER TABLE ONLY control.erasure_tombstones
    ADD CONSTRAINT erasure_tombstones_source_request_id_fkey FOREIGN KEY (source_request_id) REFERENCES control.data_subject_requests(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.erasure_tombstones
    ADD CONSTRAINT erasure_tombstones_subject_user_id_fkey FOREIGN KEY (subject_user_id) REFERENCES control.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY control.erasure_tombstones
    ADD CONSTRAINT erasure_tombstones_workshop_id_fkey FOREIGN KEY (workshop_id) REFERENCES control.workshops(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.external_identities
    ADD CONSTRAINT external_identities_user_id_fkey FOREIGN KEY (user_id) REFERENCES control.users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.invitations
    ADD CONSTRAINT invitations_accepted_user_id_fkey FOREIGN KEY (accepted_user_id) REFERENCES control.users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.invitations
    ADD CONSTRAINT invitations_invited_by_fkey FOREIGN KEY (invited_by) REFERENCES control.users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.invitations
    ADD CONSTRAINT invitations_workshop_id_fkey FOREIGN KEY (workshop_id) REFERENCES control.workshops(id) ON DELETE CASCADE;

ALTER TABLE ONLY control.legal_holds
    ADD CONSTRAINT legal_holds_imposed_by_fkey FOREIGN KEY (imposed_by) REFERENCES control.users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.legal_holds
    ADD CONSTRAINT legal_holds_released_by_fkey FOREIGN KEY (released_by) REFERENCES control.users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.membership_targets
    ADD CONSTRAINT membership_targets_workshop_id_user_id_fkey FOREIGN KEY (workshop_id, user_id) REFERENCES control.memberships(workshop_id, user_id) ON DELETE CASCADE;

ALTER TABLE ONLY control.memberships
    ADD CONSTRAINT memberships_user_id_fkey FOREIGN KEY (user_id) REFERENCES control.users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.memberships
    ADD CONSTRAINT memberships_workshop_id_fkey FOREIGN KEY (workshop_id) REFERENCES control.workshops(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.odoo_databases
    ADD CONSTRAINT odoo_databases_service_instance_workshop_fkey FOREIGN KEY (service_instance_id, workshop_id) REFERENCES control.service_instances(id, workshop_id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.odoo_databases
    ADD CONSTRAINT odoo_databases_source_database_id_workshop_id_fkey FOREIGN KEY (source_database_id, workshop_id) REFERENCES control.odoo_databases(id, workshop_id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.odoo_databases
    ADD CONSTRAINT odoo_databases_workshop_id_fkey FOREIGN KEY (workshop_id) REFERENCES control.workshops(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.workshop_recovery_points
    ADD CONSTRAINT odoo_recovery_points_database_id_workshop_id_fkey FOREIGN KEY (database_id, workshop_id) REFERENCES control.odoo_databases(id, workshop_id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.workshop_recovery_points
    ADD CONSTRAINT odoo_recovery_points_operation_id_fkey FOREIGN KEY (operation_id) REFERENCES control.operations(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.workshop_recovery_points
    ADD CONSTRAINT odoo_recovery_points_requested_by_fkey FOREIGN KEY (requested_by) REFERENCES control.users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.workshop_recovery_points
    ADD CONSTRAINT odoo_recovery_points_workshop_id_fkey FOREIGN KEY (workshop_id) REFERENCES control.workshops(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.operations
    ADD CONSTRAINT operations_requested_by_fkey FOREIGN KEY (requested_by) REFERENCES control.users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.operations
    ADD CONSTRAINT operations_target_user_id_fkey FOREIGN KEY (target_user_id) REFERENCES control.users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.operations
    ADD CONSTRAINT operations_workshop_id_fkey FOREIGN KEY (workshop_id) REFERENCES control.workshops(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.outbox
    ADD CONSTRAINT outbox_invitation_id_fkey FOREIGN KEY (invitation_id) REFERENCES control.invitations(id) ON DELETE CASCADE;

ALTER TABLE ONLY control.outbox
    ADD CONSTRAINT outbox_invitation_tenant_recipient_fkey FOREIGN KEY (invitation_id, workshop_id, recipient) REFERENCES control.invitations(id, workshop_id, email) ON DELETE CASCADE;

ALTER TABLE ONLY control.outbox
    ADD CONSTRAINT outbox_workshop_id_fkey FOREIGN KEY (workshop_id) REFERENCES control.workshops(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.ownership_transfers
    ADD CONSTRAINT ownership_transfers_from_user_id_fkey FOREIGN KEY (from_user_id) REFERENCES control.users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.ownership_transfers
    ADD CONSTRAINT ownership_transfers_to_user_id_fkey FOREIGN KEY (to_user_id) REFERENCES control.users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.ownership_transfers
    ADD CONSTRAINT ownership_transfers_workshop_id_fkey FOREIGN KEY (workshop_id) REFERENCES control.workshops(id) ON DELETE CASCADE;

ALTER TABLE ONLY control.platform_role_assignments
    ADD CONSTRAINT platform_role_assignments_granted_by_fkey FOREIGN KEY (granted_by) REFERENCES control.users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.platform_role_assignments
    ADD CONSTRAINT platform_role_assignments_revoked_by_fkey FOREIGN KEY (revoked_by) REFERENCES control.users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.platform_role_assignments
    ADD CONSTRAINT platform_role_assignments_user_id_fkey FOREIGN KEY (user_id) REFERENCES control.users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.privacy_incidents
    ADD CONSTRAINT privacy_incidents_created_by_fkey FOREIGN KEY (created_by) REFERENCES control.users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.privacy_platform_state
    ADD CONSTRAINT privacy_platform_register_version_fk FOREIGN KEY (approved_processing_register_version) REFERENCES control.processing_register_versions(version) ON DELETE RESTRICT;

ALTER TABLE ONLY control.privacy_platform_state
    ADD CONSTRAINT privacy_platform_retention_version_fk FOREIGN KEY (approved_retention_policy_version) REFERENCES control.retention_policy_versions(version) ON DELETE RESTRICT;

ALTER TABLE ONLY control.processing_holds
    ADD CONSTRAINT processing_holds_data_subject_request_id_fkey FOREIGN KEY (data_subject_request_id) REFERENCES control.data_subject_requests(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.processing_holds
    ADD CONSTRAINT processing_holds_released_by_fkey FOREIGN KEY (released_by) REFERENCES control.users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.processing_holds
    ADD CONSTRAINT processing_holds_subject_user_id_fkey FOREIGN KEY (subject_user_id) REFERENCES control.users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.processing_holds
    ADD CONSTRAINT processing_holds_workshop_id_fkey FOREIGN KEY (workshop_id) REFERENCES control.workshops(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.processing_register_versions
    ADD CONSTRAINT processing_register_versions_approved_by_fkey FOREIGN KEY (approved_by) REFERENCES control.users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.processor_approvals
    ADD CONSTRAINT processor_approvals_processing_register_version_fkey FOREIGN KEY (processing_register_version) REFERENCES control.processing_register_versions(version) ON DELETE RESTRICT;

ALTER TABLE ONLY control.retention_policy_versions
    ADD CONSTRAINT retention_policy_versions_approved_by_fkey FOREIGN KEY (approved_by) REFERENCES control.users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.retention_runs
    ADD CONSTRAINT retention_runs_operation_id_fkey FOREIGN KEY (operation_id) REFERENCES control.operations(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.retention_runs
    ADD CONSTRAINT retention_runs_policy_version_fkey FOREIGN KEY (policy_version) REFERENCES control.retention_policy_versions(version) ON DELETE RESTRICT;

ALTER TABLE ONLY control.service_instances
    ADD CONSTRAINT service_instances_workshop_id_fkey FOREIGN KEY (workshop_id) REFERENCES control.workshops(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.tenant_release_adoptions
    ADD CONSTRAINT tenant_release_adoptions_database_workshop_fkey FOREIGN KEY (database_id, workshop_id) REFERENCES control.odoo_databases(id, workshop_id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.tenant_release_adoptions
    ADD CONSTRAINT tenant_release_adoptions_registry_version_fk FOREIGN KEY (registry_version) REFERENCES control.capability_registry_versions(version) ON DELETE RESTRICT;

ALTER TABLE ONLY control.tenant_release_adoptions
    ADD CONSTRAINT tenant_release_adoptions_release_id_fkey FOREIGN KEY (release_id) REFERENCES control.application_releases(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.tenant_release_adoptions
    ADD CONSTRAINT tenant_release_adoptions_workshop_id_fkey FOREIGN KEY (workshop_id) REFERENCES control.workshops(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.usage_counters
    ADD CONSTRAINT usage_counters_workshop_id_fkey FOREIGN KEY (workshop_id) REFERENCES control.workshops(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.usage_reservations
    ADD CONSTRAINT usage_reservations_operation_id_fkey FOREIGN KEY (operation_id) REFERENCES control.operations(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.usage_reservations
    ADD CONSTRAINT usage_reservations_workshop_id_fkey FOREIGN KEY (workshop_id) REFERENCES control.workshops(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.webshop_domain_provider_deletion_attempts
    ADD CONSTRAINT webshop_domain_provider_delet_last_dispatch_operation_id_w_fkey FOREIGN KEY (last_dispatch_operation_id, workshop_id) REFERENCES control.operations(id, workshop_id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.webshop_domain_provider_deletion_attempts
    ADD CONSTRAINT webshop_domain_provider_delet_last_observation_operation_i_fkey FOREIGN KEY (last_observation_operation_id, workshop_id) REFERENCES control.operations(id, workshop_id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.webshop_domain_provider_deletion_attempts
    ADD CONSTRAINT webshop_domain_provider_deletion__operation_id_workshop_id_fkey FOREIGN KEY (operation_id, workshop_id) REFERENCES control.operations(id, workshop_id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.webshop_domain_provider_deletion_attempts
    ADD CONSTRAINT webshop_domain_provider_deletion_att_domain_id_workshop_id_fkey FOREIGN KEY (domain_id, workshop_id) REFERENCES control.webshop_domains(id, workshop_id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.webshop_domains
    ADD CONSTRAINT webshop_domains_created_by_fkey FOREIGN KEY (created_by) REFERENCES control.users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.webshop_domains
    ADD CONSTRAINT webshop_domains_operation_workshop_fkey FOREIGN KEY (operation_id, workshop_id) REFERENCES control.operations(id, workshop_id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.webshop_domains
    ADD CONSTRAINT webshop_domains_workshop_id_fkey FOREIGN KEY (workshop_id) REFERENCES control.workshops(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.webshop_email_domains
    ADD CONSTRAINT webshop_email_domains_created_by_fkey FOREIGN KEY (created_by) REFERENCES control.users(id);

ALTER TABLE ONLY control.webshop_email_domains
    ADD CONSTRAINT webshop_email_domains_operation_workshop_fkey FOREIGN KEY (operation_id, workshop_id) REFERENCES control.operations(id, workshop_id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.webshop_email_domains
    ADD CONSTRAINT webshop_email_domains_test_outbox_id_fkey FOREIGN KEY (test_outbox_id) REFERENCES control.outbox(id);

ALTER TABLE ONLY control.webshop_email_domains
    ADD CONSTRAINT webshop_email_domains_test_outbox_tenant_fkey FOREIGN KEY (test_outbox_id, workshop_id) REFERENCES control.outbox(id, workshop_id);

ALTER TABLE ONLY control.webshop_email_domains
    ADD CONSTRAINT webshop_email_domains_workshop_id_fkey FOREIGN KEY (workshop_id) REFERENCES control.workshops(id) ON DELETE CASCADE;

ALTER TABLE ONLY control.webshop_onboarding
    ADD CONSTRAINT webshop_onboarding_operation_id_fkey FOREIGN KEY (operation_id) REFERENCES control.operations(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.webshop_onboarding
    ADD CONSTRAINT webshop_onboarding_workshop_id_fkey FOREIGN KEY (workshop_id) REFERENCES control.workshops(id) ON DELETE CASCADE;

ALTER TABLE ONLY control.worker_heartbeats
    ADD CONSTRAINT worker_heartbeats_active_operation_id_fkey FOREIGN KEY (active_operation_id) REFERENCES control.operations(id) ON DELETE SET NULL;

ALTER TABLE ONLY control.workshop_deletions
    ADD CONSTRAINT workshop_deletions_final_recovery_workshop_fkey FOREIGN KEY (final_recovery_point_id, workshop_id) REFERENCES control.workshop_recovery_points(id, workshop_id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.workshop_deletions
    ADD CONSTRAINT workshop_deletions_operation_workshop_fkey FOREIGN KEY (operation_id, workshop_id) REFERENCES control.operations(id, workshop_id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.workshop_deletions
    ADD CONSTRAINT workshop_deletions_requested_by_fkey FOREIGN KEY (requested_by) REFERENCES control.users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.workshop_deletions
    ADD CONSTRAINT workshop_deletions_workshop_id_fkey FOREIGN KEY (workshop_id) REFERENCES control.workshops(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.workshop_modules
    ADD CONSTRAINT workshop_modules_application_release_id_fkey FOREIGN KEY (application_release_id) REFERENCES control.application_releases(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.workshop_modules
    ADD CONSTRAINT workshop_modules_operation_id_fkey FOREIGN KEY (operation_id) REFERENCES control.operations(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.workshop_modules
    ADD CONSTRAINT workshop_modules_registry_entry_fk FOREIGN KEY (registry_version, module_key) REFERENCES control.capability_registry_entries(registry_version, capability_key) ON DELETE RESTRICT;

ALTER TABLE ONLY control.workshop_modules
    ADD CONSTRAINT workshop_modules_requested_by_fkey FOREIGN KEY (requested_by) REFERENCES control.users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.workshop_modules
    ADD CONSTRAINT workshop_modules_workshop_id_fkey FOREIGN KEY (workshop_id) REFERENCES control.workshops(id) ON DELETE RESTRICT;

ALTER TABLE ONLY control.workshop_recovery_components
    ADD CONSTRAINT workshop_recovery_components_recovery_workshop_fkey FOREIGN KEY (recovery_point_id, workshop_id) REFERENCES control.workshop_recovery_points(id, workshop_id) ON DELETE CASCADE;

ALTER TABLE ONLY control.workshop_recovery_rehearsals
    ADD CONSTRAINT workshop_recovery_rehearsals_recovery_workshop_fkey FOREIGN KEY (recovery_point_id, workshop_id) REFERENCES control.workshop_recovery_points(id, workshop_id) ON DELETE CASCADE;

ALTER TABLE ONLY control.workshop_recovery_rehearsals
    ADD CONSTRAINT workshop_recovery_rehearsals_workshop_id_fkey FOREIGN KEY (workshop_id) REFERENCES control.workshops(id) ON DELETE CASCADE;

ALTER TABLE ONLY control.workshop_routes
    ADD CONSTRAINT workshop_routes_workshop_id_fkey FOREIGN KEY (workshop_id) REFERENCES control.workshops(id) ON DELETE CASCADE;

-- Seed rows.
INSERT INTO control.periodic_admission_cursors (workflow, after_id, updated_at) VALUES ('tenant-reconcile', NULL, now());
INSERT INTO control.periodic_admission_cursors (workflow, after_id, updated_at) VALUES ('webshop-domain', NULL, now());
INSERT INTO control.periodic_admission_cursors (workflow, after_id, updated_at) VALUES ('webshop-email-domain', NULL, now());
INSERT INTO control.platform_authority_state (singleton, initial_admin_bootstrapped, bootstrapped_at) VALUES (true, false, NULL);
INSERT INTO control.privacy_export_cleanup_lease (singleton, lease_owner, lease_token, lease_expires_at, fence_token, updated_at) VALUES (true, NULL, NULL, NULL, 0, now());
INSERT INTO control.privacy_platform_state (singleton, controller_ref, dpo_ref, production_personal_data_allowed, approved_retention_policy_version, approved_processing_register_version, dpia_approval_ref, version, updated_at) VALUES (true, NULL, NULL, false, NULL, NULL, NULL, 1, now());

-- Only the grants below may execute control functions.
revoke all on all functions in schema control from public;

-- Row-level security: owner bypasses, control_app sees every workshop,
-- control_tenant_api and control_driver see only the current workshop.
alter table control.email_delivery_events enable row level security;
alter table control.email_suppressions enable row level security;
alter table control.invitations enable row level security;
alter table control.memberships enable row level security;
alter table control.outbox enable row level security;
alter table control.ownership_transfers enable row level security;
alter table control.webshop_domain_provider_deletion_attempts enable row level security;
alter table control.webshop_domains enable row level security;
alter table control.webshop_email_domains enable row level security;
alter table control.workshop_recovery_components enable row level security;
alter table control.workshop_recovery_points enable row level security;
alter table control.workshop_recovery_rehearsals enable row level security;

do $grants$
begin
    if exists (select 1 from pg_roles where rolname = 'control_app') then
        grant usage on schema control to control_app;
        grant INSERT, SELECT, UPDATE on table control.application_releases to control_app;
        grant INSERT, SELECT on table control.audit_events to control_app;
        grant SELECT on table control.capability_registry_entries to control_app;
        grant SELECT, UPDATE on table control.capability_registry_versions to control_app;
        grant INSERT, SELECT, UPDATE on table control.carrier_secrets to control_app;
        grant DELETE, INSERT, SELECT, UPDATE on table control.commands to control_app;
        grant SELECT on table control.data_subject_export_status to control_app;
        grant INSERT, SELECT, UPDATE on table control.data_subject_exports to control_app;
        grant INSERT, SELECT, UPDATE on table control.data_subject_processor_tasks to control_app;
        grant INSERT, SELECT, UPDATE on table control.data_subject_requests to control_app;
        grant SELECT on table control.deployment_driver_operations to control_app;
        grant SELECT on table control.email_suppressions to control_app;
        grant DELETE, INSERT, SELECT, UPDATE on table control.entitlements to control_app;
        grant INSERT, SELECT, UPDATE on table control.erasure_restore_replays to control_app;
        grant INSERT, SELECT on table control.erasure_subject_lookups to control_app;
        grant INSERT, SELECT, UPDATE on table control.erasure_tombstones to control_app;
        grant DELETE, INSERT, SELECT, UPDATE on table control.external_identities to control_app;
        grant SELECT on table control.gateway_routes to control_app;
        grant SELECT on table control.invitations to control_app;
        grant INSERT, SELECT, UPDATE on table control.legal_holds to control_app;
        grant DELETE, INSERT, SELECT, UPDATE on table control.membership_targets to control_app;
        grant SELECT on table control.memberships to control_app;
        grant DELETE, INSERT, SELECT, UPDATE on table control.odoo_databases to control_app;
        grant DELETE, INSERT, SELECT, UPDATE on table control.operations to control_app;
        grant INSERT, SELECT, UPDATE on table control.outbox to control_app;
        grant DELETE, INSERT, SELECT, UPDATE on table control.ownership_transfers to control_app;
        grant SELECT, UPDATE on table control.platform_authority_state to control_app;
        grant INSERT, SELECT, UPDATE on table control.platform_role_assignments to control_app;
        grant INSERT, SELECT, UPDATE on table control.privacy_incidents to control_app;
        grant SELECT on table control.privacy_platform_state to control_app;
        grant INSERT, SELECT, UPDATE on table control.processing_holds to control_app;
        grant SELECT on table control.processing_register_versions to control_app;
        grant SELECT on table control.processor_approvals to control_app;
        grant DELETE, INSERT, SELECT, UPDATE on table control.product_lookup_cache to control_app;
        grant INSERT, SELECT, UPDATE on table control.product_lookup_fills to control_app;
        grant DELETE, INSERT, SELECT, UPDATE on table control.provider_rate_limits to control_app;
        grant SELECT on table control.retention_policy_versions to control_app;
        grant INSERT, SELECT on table control.retention_runs to control_app;
        grant DELETE, INSERT, SELECT, UPDATE on table control.service_instances to control_app;
        grant INSERT, SELECT, UPDATE on table control.tenant_release_adoptions to control_app;
        grant DELETE, INSERT, SELECT, UPDATE on table control.usage_counters to control_app;
        grant DELETE, INSERT, SELECT, UPDATE on table control.usage_reservations to control_app;
        grant DELETE, INSERT, SELECT, UPDATE on table control.users to control_app;
        grant SELECT, UPDATE on table control.webshop_domains to control_app;
        grant SELECT, UPDATE on table control.webshop_email_domains to control_app;
        grant INSERT, SELECT, UPDATE on table control.webshop_onboarding to control_app;
        grant INSERT, SELECT, UPDATE on table control.worker_heartbeats to control_app;
        grant DELETE, INSERT, SELECT, UPDATE on table control.workshop_deletions to control_app;
        grant DELETE, INSERT, SELECT, UPDATE on table control.workshop_modules to control_app;
        grant DELETE, INSERT, SELECT, UPDATE on table control.workshop_recovery_components to control_app;
        grant INSERT, SELECT, UPDATE on table control.workshop_recovery_points to control_app;
        grant INSERT, SELECT on table control.workshop_recovery_rehearsals to control_app;
        grant INSERT, SELECT, UPDATE on table control.workshop_routes to control_app;
        grant DELETE, INSERT, SELECT, UPDATE on table control.workshops to control_app;
        grant UPDATE (attempt, finished_at, lease_expires_at, lease_owner, lease_token, next_attempt_at, safe_error, started_at, state) on table control.workshop_recovery_rehearsals to control_app;
        grant execute on function control.accept_invitation_membership(uuid,integer,uuid,uuid) to control_app;
        grant execute on function control.admit_due_tenant_reconciliations(integer,text,text,text) to control_app;
        grant execute on function control.admit_due_webshop_domain_reconciliations(integer,text,text) to control_app;
        grant execute on function control.admit_due_webshop_email_domain_reconciliations(integer,text,text) to control_app;
        grant execute on function control.advance_webshop_domain_provider_deletion(uuid,integer,text,uuid,uuid,text,text,text) to control_app;
        grant execute on function control.claim_privacy_export_cleanup(text) to control_app;
        grant execute on function control.consume_data_subject_export(uuid,uuid) to control_app;
        grant execute on function control.current_workshop_id() to control_app;
        grant execute on function control.discover_due_backup_memberships(integer) to control_app;
        grant execute on function control.erasure_lookup_available(uuid) to control_app;
        grant execute on function control.insert_initial_workshop_owner(uuid,uuid,uuid) to control_app;
        grant execute on function control.insert_platform_deletion_recovery_point(uuid,uuid,uuid,uuid) to control_app;
        grant execute on function control.legal_hold_applies(text,uuid,uuid[]) to control_app;
        grant execute on function control.lock_active_capability_registry() to control_app;
        grant execute on function control.lock_live_invitation(uuid,integer) to control_app;
        grant execute on function control.mark_privacy_export_artifact_purged(uuid,text,text,uuid,bigint) to control_app;
        grant execute on function control.purge_expired_data_subject_exports() to control_app;
        grant execute on function control.read_managed_invitation(uuid,uuid) to control_app;
        grant execute on function control.read_privacy_subject_workshops(uuid,uuid,integer,text,integer) to control_app;
        grant execute on function control.record_transactional_outbox_delivery_event(uuid,uuid,uuid,uuid,uuid,text,timestamp with time zone) to control_app;
        grant execute on function control.release_privacy_export_cleanup(text,uuid,bigint) to control_app;
        grant execute on function control.renew_privacy_export_cleanup(text,uuid,bigint) to control_app;
        grant execute on function control.run_privacy_retention_batch(uuid,uuid,integer,text,integer) to control_app;
        create policy email_delivery_events_app on control.email_delivery_events for all to control_app using (true) with check (true);
        create policy email_suppressions_app on control.email_suppressions for all to control_app using (true) with check (true);
        create policy invitations_app on control.invitations for all to control_app using (true) with check (true);
        create policy memberships_app on control.memberships for all to control_app using (true) with check (true);
        create policy outbox_app on control.outbox for all to control_app using (true) with check (true);
        create policy ownership_transfers_app on control.ownership_transfers for all to control_app using (true) with check (true);
        create policy webshop_domain_provider_deletion_attempts_app on control.webshop_domain_provider_deletion_attempts for all to control_app using (true) with check (true);
        create policy webshop_domains_app on control.webshop_domains for all to control_app using (true) with check (true);
        create policy webshop_email_domains_app on control.webshop_email_domains for all to control_app using (true) with check (true);
        create policy workshop_recovery_components_app on control.workshop_recovery_components for all to control_app using (true) with check (true);
        create policy workshop_recovery_points_app on control.workshop_recovery_points for all to control_app using (true) with check (true);
        create policy workshop_recovery_rehearsals_app on control.workshop_recovery_rehearsals for all to control_app using (true) with check (true);
    end if;
end
$grants$;

do $grants$
begin
    if exists (select 1 from pg_roles where rolname = 'control_tenant_api') then
        grant usage on schema control to control_tenant_api;
        grant SELECT on table control.application_releases to control_tenant_api;
        grant INSERT on table control.audit_events to control_tenant_api;
        grant SELECT on table control.capability_registry_entries to control_tenant_api;
        grant SELECT on table control.capability_registry_versions to control_tenant_api;
        grant INSERT, SELECT, UPDATE on table control.carrier_secrets to control_tenant_api;
        grant INSERT, SELECT, UPDATE on table control.commands to control_tenant_api;
        grant SELECT on table control.email_suppressions to control_tenant_api;
        grant SELECT on table control.entitlements to control_tenant_api;
        grant INSERT on table control.erasure_restore_replays to control_tenant_api;
        grant SELECT on table control.erasure_tombstones to control_tenant_api;
        grant INSERT, SELECT, UPDATE on table control.invitations to control_tenant_api;
        grant INSERT, SELECT, UPDATE on table control.membership_targets to control_tenant_api;
        grant SELECT, UPDATE on table control.memberships to control_tenant_api;
        grant INSERT, SELECT, UPDATE on table control.odoo_databases to control_tenant_api;
        grant INSERT, SELECT on table control.operations to control_tenant_api;
        grant INSERT, SELECT on table control.outbox to control_tenant_api;
        grant INSERT, SELECT, UPDATE on table control.ownership_transfers to control_tenant_api;
        grant SELECT on table control.service_instances to control_tenant_api;
        grant SELECT on table control.tenant_release_adoptions to control_tenant_api;
        grant SELECT on table control.users to control_tenant_api;
        grant SELECT, UPDATE on table control.webshop_domains to control_tenant_api;
        grant INSERT, SELECT, UPDATE on table control.webshop_email_domains to control_tenant_api;
        grant INSERT, SELECT, UPDATE on table control.webshop_onboarding to control_tenant_api;
        grant INSERT, SELECT, UPDATE on table control.workshop_modules to control_tenant_api;
        grant INSERT, SELECT on table control.workshop_recovery_points to control_tenant_api;
        grant SELECT, UPDATE on table control.workshops to control_tenant_api;
        grant execute on function control.claim_webshop_domain(uuid,uuid,text,text,text,text,uuid) to control_tenant_api;
        grant execute on function control.current_workshop_id() to control_tenant_api;
        create policy email_suppressions_tenant_api_read on control.email_suppressions as PERMISSIVE for SELECT to control_tenant_api using ((workshop_id = control.current_workshop_id()));
        create policy invitations_tenant_api_insert on control.invitations as PERMISSIVE for INSERT to control_tenant_api with check ((workshop_id = control.current_workshop_id()));
        create policy invitations_tenant_api_read on control.invitations as PERMISSIVE for SELECT to control_tenant_api using ((workshop_id = control.current_workshop_id()));
        create policy invitations_tenant_api_update on control.invitations as PERMISSIVE for UPDATE to control_tenant_api using ((workshop_id = control.current_workshop_id())) with check ((workshop_id = control.current_workshop_id()));
        create policy memberships_tenant_api_read on control.memberships as PERMISSIVE for SELECT to control_tenant_api using ((workshop_id = control.current_workshop_id()));
        create policy memberships_tenant_api_update on control.memberships as PERMISSIVE for UPDATE to control_tenant_api using ((workshop_id = control.current_workshop_id())) with check ((workshop_id = control.current_workshop_id()));
        create policy outbox_tenant_api_insert on control.outbox as PERMISSIVE for INSERT to control_tenant_api with check ((workshop_id = control.current_workshop_id()));
        create policy outbox_tenant_api_read on control.outbox as PERMISSIVE for SELECT to control_tenant_api using ((workshop_id = control.current_workshop_id()));
        create policy ownership_transfers_tenant_api on control.ownership_transfers as PERMISSIVE for ALL to control_tenant_api using ((workshop_id = control.current_workshop_id())) with check ((workshop_id = control.current_workshop_id()));
        create policy webshop_domains_tenant_api_read on control.webshop_domains as PERMISSIVE for SELECT to control_tenant_api using ((workshop_id = control.current_workshop_id()));
        create policy webshop_domains_tenant_api_update on control.webshop_domains as PERMISSIVE for UPDATE to control_tenant_api using ((workshop_id = control.current_workshop_id())) with check ((workshop_id = control.current_workshop_id()));
        create policy webshop_email_domains_tenant_api_insert on control.webshop_email_domains as PERMISSIVE for INSERT to control_tenant_api with check ((workshop_id = control.current_workshop_id()));
        create policy webshop_email_domains_tenant_api_read on control.webshop_email_domains as PERMISSIVE for SELECT to control_tenant_api using ((workshop_id = control.current_workshop_id()));
        create policy webshop_email_domains_tenant_api_update on control.webshop_email_domains as PERMISSIVE for UPDATE to control_tenant_api using ((workshop_id = control.current_workshop_id())) with check ((workshop_id = control.current_workshop_id()));
        create policy workshop_recovery_points_tenant_api_insert on control.workshop_recovery_points as PERMISSIVE for INSERT to control_tenant_api with check ((workshop_id = control.current_workshop_id()));
        create policy workshop_recovery_points_tenant_api_read on control.workshop_recovery_points as PERMISSIVE for SELECT to control_tenant_api using ((workshop_id = control.current_workshop_id()));
    end if;
end
$grants$;

do $grants$
begin
    if exists (select 1 from pg_roles where rolname = 'control_driver') then
        grant usage on schema control to control_driver;
        grant INSERT, SELECT, UPDATE on table control.application_releases to control_driver;
        grant SELECT on table control.data_subject_requests to control_driver;
        grant SELECT on table control.deployment_driver_operations to control_driver;
        grant SELECT on table control.erasure_restore_replays to control_driver;
        grant SELECT on table control.erasure_tombstones to control_driver;
        grant SELECT on table control.external_identities to control_driver;
        grant SELECT on table control.gateway_routes to control_driver;
        grant SELECT on table control.memberships to control_driver;
        grant SELECT, UPDATE on table control.odoo_databases to control_driver;
        grant SELECT, UPDATE on table control.operations to control_driver;
        grant SELECT on table control.service_instances to control_driver;
        grant INSERT, SELECT, UPDATE on table control.tenant_release_adoptions to control_driver;
        grant DELETE, INSERT, SELECT on table control.workshop_recovery_components to control_driver;
        grant SELECT, UPDATE on table control.workshop_recovery_points to control_driver;
        grant SELECT, UPDATE on table control.workshop_routes to control_driver;
        grant INSERT (action, idempotency_key, request_digest, workshop_id) on table control.deployment_driver_operations to control_driver;
        grant UPDATE (response, safe_error, state, updated_at) on table control.deployment_driver_operations to control_driver;
        grant UPDATE (runtime_spec) on table control.service_instances to control_driver;
        grant execute on function control.current_workshop_id() to control_driver;
        create policy memberships_driver_read on control.memberships as PERMISSIVE for SELECT to control_driver using ((workshop_id = control.current_workshop_id()));
        create policy workshop_recovery_components_driver_tenant on control.workshop_recovery_components as PERMISSIVE for ALL to control_driver using (((workshop_id = control.current_workshop_id()) AND (EXISTS ( SELECT 1
           FROM control.workshop_recovery_points recovery
          WHERE ((recovery.id = workshop_recovery_components.recovery_point_id) AND (recovery.workshop_id = control.current_workshop_id())))))) with check (((workshop_id = control.current_workshop_id()) AND (EXISTS ( SELECT 1
           FROM control.workshop_recovery_points recovery
          WHERE ((recovery.id = workshop_recovery_components.recovery_point_id) AND (recovery.workshop_id = control.current_workshop_id()))))));
        create policy workshop_recovery_points_driver_read on control.workshop_recovery_points as PERMISSIVE for SELECT to control_driver using ((workshop_id = control.current_workshop_id()));
        create policy workshop_recovery_points_driver_update on control.workshop_recovery_points as PERMISSIVE for UPDATE to control_driver using ((workshop_id = control.current_workshop_id())) with check ((workshop_id = control.current_workshop_id()));
    end if;
end
$grants$;

alter default privileges revoke all on functions from public;
