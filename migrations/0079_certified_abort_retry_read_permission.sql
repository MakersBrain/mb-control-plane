-- Existing operation.retry authorization remains responsible for the caller.
-- Expose only the exact pre-upgrade abort eligibility bit to that workflow.
do $migration$ begin
 if exists(select 1 from pg_roles where rolname='control_api') then
  grant execute on function control.worker_release_preupgrade_abort_eligible(uuid) to control_api;
 end if;
end $migration$;
