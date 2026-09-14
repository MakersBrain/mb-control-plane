-- Expose the route-set publication protocol state to the deployment driver.
--
-- The protocol state is a single global switch: the route-set functions answer
-- `protocol_inactive` until it reaches `generation_v1`, and every flat wrapper
-- answers busy once it leaves `flat_v1`. The driver must therefore know which
-- protocol is active before it takes a host guard and starts reconciling, and
-- it cannot read the state table directly: the driver ledger role holds only
-- execute rights on security-definer functions.
--
-- This reader returns readiness for one named surface and nothing else. It
-- exposes no publication identity, lease, or fence, so it grants the driver no
-- authority it did not already have.

create function control.route_set_publication_protocol_ready(p_surface text)
returns boolean
language sql
security definer
set search_path = pg_catalog, control
stable
as $function$
 select case p_surface
   when 'normal' then state.mode='generation_v1' and state.normal_ready
   when 'recovery' then state.mode='generation_v1' and state.recovery_ready
   when 'startup' then state.mode='generation_v1' and state.startup_ready
   when 'release' then state.mode='generation_v1' and state.release_ready
  end
 from control.route_set_publication_protocol_state state
 where state.singleton;
$function$;

comment on function control.route_set_publication_protocol_ready(text) is
 'Whether the route-set publication protocol is active for one named surface. '
 'Returns null for an unknown surface so a caller fails closed.';

revoke all on function control.route_set_publication_protocol_ready(text) from public;

do $$
begin
 if exists(select 1 from pg_roles where rolname='control_driver_ledger') then
  grant execute on function control.route_set_publication_protocol_ready(text)
   to control_driver_ledger;
 end if;
end $$;
