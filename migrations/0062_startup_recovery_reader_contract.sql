-- Expose immutable recovery evidence only to the live claim holder.
-- The driver must not read the underlying publication table directly.
create or replace function control.read_interrupted_route_set_startup_publication_state(
 p_publication_id uuid,p_reconciliation_owner uuid,p_reconciliation_token uuid,p_claim_fence bigint
) returns table(outcome text,state jsonb)
language plpgsql stable security definer set search_path=pg_catalog,control as $function$
declare v_publication control.workshop_route_set_publications%rowtype;
 v_claim control.workshop_route_set_startup_recovery_claims%rowtype;
begin
 select * into v_claim from control.workshop_route_set_startup_recovery_claims
  where publication_id=p_publication_id and claim_fence=p_claim_fence
   and reconciliation_owner=p_reconciliation_owner and reconciliation_token=p_reconciliation_token
   and reconciliation_expires_at>now();
 if not found then return query select 'claim_lost',null::jsonb; return; end if;
 select * into v_publication from control.workshop_route_set_publications
  where publication_id=p_publication_id and publication_kind='startup' and phase='quarantined';
 if not found then return query select 'not_found',null::jsonb; return; end if;
 return query select 'claimed',jsonb_build_object(
  'protocol_version',v_publication.protocol_version,'publication_id',v_publication.publication_id,
  'publication_kind','startup','startup_effect_run_id',v_publication.startup_effect_run_id,
  'interrupted_phase',v_publication.interrupted_phase,'claim_mode',v_claim.claim_mode,
  'claim_fence',v_claim.claim_fence,'selector',v_publication.selector,
  'snapshot_count',v_publication.snapshot_count,'route_set_digest',v_publication.route_set_digest,
  'original_instance_owner',v_publication.original_instance_owner,
  'global_fence_token',v_publication.original_global_fence_token,
  'sealed_count',v_publication.sealed_count,
  'sealed_present_count',v_publication.sealed_present_count,
  'prior_selector',v_publication.prior_selector,
  'prior_directory_device',v_publication.prior_directory_device,
  'prior_directory_inode',v_publication.prior_directory_inode,
  'prior_loaded_identity',v_publication.prior_loaded_identity,
  'candidate_directory_device',v_publication.candidate_directory_device,
  'candidate_directory_inode',v_publication.candidate_directory_inode,
  'observed_selector',v_publication.observed_selector,
  'observed_loaded_identity',v_publication.observed_loaded_identity);
end $function$;

-- Expose only the existing domain-separated digest calculation, not the
-- pgcrypto function or publication table, to the restricted ledger role.
alter function control.route_set_startup_terminal_decision_digest(uuid,bigint,uuid,text,text)
 security definer;
