-- Operator-driven activation of the route-set publication protocol.
--
-- Migration 0027 seeds the protocol at `flat_v1` with every surface readiness
-- false and defines the state machine, but nothing has ever been able to
-- advance it. Activation is therefore impossible today, and the route-set
-- functions answer `protocol_inactive` forever while the flat wrappers keep
-- serving.
--
-- Activation is deliberately not automatic. The switch is global and one-way
-- in effect: the moment the mode leaves `flat_v1` every flat wrapper answers
-- busy, so a deployment must not cross it until every driver surface -- route
-- application, maintenance, recovery, release and startup -- issues route-set
-- calls. These functions make the transition possible and auditable; the
-- decision to run them stays with the operator.
--
-- The transition is two-phase, mirroring the state machine: `activating_v1`
-- claims an activation epoch while the flat wrappers quiesce, and
-- `generation_v1` records the completion instant. Both are idempotent for the
-- state they establish and refuse any other transition.

create function control.begin_route_set_publication_protocol_activation()
returns text
language plpgsql
security definer
set search_path = pg_catalog, control
as $function$
declare v_state control.route_set_publication_protocol_state%rowtype;
begin
 select * into strict v_state from control.route_set_publication_protocol_state
  where singleton for update;
 if v_state.mode='activating_v1' then
  return 'already_activating';
 end if;
 if v_state.mode='generation_v1' then
  return 'already_activated';
 end if;
 update control.route_set_publication_protocol_state
  set mode='activating_v1',
      normal_ready=true,recovery_ready=true,startup_ready=true,release_ready=true,
      activation_epoch=v_state.activation_epoch+1,
      activated_at=null,
      updated_at=now()
  where singleton;
 return 'activating';
end $function$;

create function control.finish_route_set_publication_protocol_activation()
returns text
language plpgsql
security definer
set search_path = pg_catalog, control
as $function$
declare v_state control.route_set_publication_protocol_state%rowtype;
begin
 select * into strict v_state from control.route_set_publication_protocol_state
  where singleton for update;
 if v_state.mode='generation_v1' then
  return 'already_activated';
 end if;
 if v_state.mode<>'activating_v1' then
  return 'not_activating';
 end if;
 update control.route_set_publication_protocol_state
  set mode='generation_v1',activated_at=now(),updated_at=now()
  where singleton;
 return 'activated';
end $function$;

-- Reversal exists for a rehearsal that has not yet published a generation.
-- It refuses once any route-set publication is durable, because the flat
-- wrappers cannot interpret generation state.
create function control.abandon_route_set_publication_protocol_activation()
returns text
language plpgsql
security definer
set search_path = pg_catalog, control
as $function$
declare v_state control.route_set_publication_protocol_state%rowtype; v_published bigint;
begin
 select * into strict v_state from control.route_set_publication_protocol_state
  where singleton for update;
 if v_state.mode='flat_v1' then
  return 'already_flat';
 end if;
 select count(*) into v_published from control.workshop_route_set_publications;
 if v_published>0 then
  return 'publications_exist';
 end if;
 update control.route_set_publication_protocol_state
  set mode='flat_v1',
      normal_ready=false,recovery_ready=false,startup_ready=false,release_ready=false,
      activation_epoch=0,activated_at=null,updated_at=now()
  where singleton;
 return 'abandoned';
end $function$;

comment on function control.begin_route_set_publication_protocol_activation() is
 'Claims an activation epoch and quiesces the flat wrappers. Run only when every '
 'driver surface issues route-set calls.';
comment on function control.finish_route_set_publication_protocol_activation() is
 'Completes activation, making the route-set functions authoritative.';
comment on function control.abandon_route_set_publication_protocol_activation() is
 'Returns an unpublished activation rehearsal to flat_v1.';

revoke all on function control.begin_route_set_publication_protocol_activation() from public;
revoke all on function control.finish_route_set_publication_protocol_activation() from public;
revoke all on function control.abandon_route_set_publication_protocol_activation() from public;
