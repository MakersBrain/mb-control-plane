-- Activate the route-set publication protocol.
--
-- Every driver surface that publishes a route generation now issues route-set
-- calls: projection publication (tenant route application), recovery
-- maintenance, recovery restore and startup. The flat publishers have no
-- remaining callers, and the admissions that never published a generation were
-- made protocol-independent in 0056.
--
-- With the code migrated, `flat_v1` is the broken state rather than the safe
-- one: the route-set functions answer `protocol_inactive`, the driver cannot
-- complete its startup publication, and it never reaches command readiness.
-- Activation therefore belongs to the migration set, so that a database and
-- the binaries that run against it agree by construction.
--
-- The transition remains the two-phase one defined in 0027 and implemented in
-- 0055: `activating_v1` claims an epoch and quiesces the flat wrappers, then
-- `generation_v1` records the completion instant. Both steps are idempotent,
-- so re-running this migration set against an already activated database is a
-- no-op rather than an error.

do $$
declare v_outcome text;
begin
 v_outcome := control.begin_route_set_publication_protocol_activation();
 if v_outcome not in ('activating','already_activating','already_activated') then
  raise exception 'route-set protocol activation could not begin: %',v_outcome;
 end if;
 v_outcome := control.finish_route_set_publication_protocol_activation();
 if v_outcome not in ('activated','already_activated') then
  raise exception 'route-set protocol activation could not complete: %',v_outcome;
 end if;
end $$;

do $$
begin
 if not (select mode='generation_v1' and normal_ready and recovery_ready
          and startup_ready and release_ready
         from control.route_set_publication_protocol_state where singleton) then
  raise exception 'route-set protocol is not active after activation';
 end if;
end $$;
