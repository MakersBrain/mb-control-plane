-- Initial activation may lock registry evidence and promote one verified slot,
-- without granting the API arbitrary registry or runtime-slot writes.
create function control.lock_active_capability_registry() returns integer
language sql security definer set search_path=pg_catalog,control as $$
 select version from control.capability_registry_versions where active for share;
$$;

create function control.activate_prepared_initial_slot(p_release_id text,p_slot text) returns bigint
language plpgsql security definer set search_path=pg_catalog,control as $$
declare changed bigint;
begin
 if not control.lock_initial_release_bootstrap() then return 0; end if;
 if not control.certify_pending_bootstrap_provisions(p_release_id) then return 0; end if;
 update control.runtime_release_slots s
 set state='active',activated_at=now(),version=s.version+1
 from control.application_releases r
 where s.runtime_key='shared-odoo' and s.slot=p_slot and s.release_id=p_release_id
 and s.state='prepared' and s.started_at is not null and s.verified_at is not null
 and r.id=p_release_id and r.status='prepared'
 and (r.manifest->>'capability_registry_version')::integer=control.lock_active_capability_registry()
 and s.odoo_subject_digest=r.odoo_subject_digest
 and s.extension_subject_digest=r.extension_subject_digest
 and s.evidence->>'release_id'=r.id
 and s.evidence->>'odoo_subject_digest'=r.odoo_subject_digest
 and s.evidence->>'extension_subject_digest'=r.extension_subject_digest
 and s.evidence->>'manifest_digest'=r.manifest_digest
 and s.evidence->>'pair_qualification_digest'=s.pair_qualification_digest
 and s.evidence->'provenance_verified'='true'::jsonb
 and s.evidence->'runtime_inspection_verified'='true'::jsonb;
 get diagnostics changed = row_count;
 return changed;
end $$;
revoke all on function control.lock_active_capability_registry() from public;
revoke all on function control.activate_prepared_initial_slot(text,text) from public;
do $$ begin
 if exists(select 1 from pg_roles where rolname='control_api') then
  grant execute on function control.lock_active_capability_registry() to control_api;
  grant execute on function control.activate_prepared_initial_slot(text,text) to control_api;
 end if;
end $$;
