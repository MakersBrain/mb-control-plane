-- Membership and entitlement operations share the membership-provisioning queue.
-- Their scoped snapshots need the primary database reference and entitlement;
-- the worker receives no authority to change either source of tenant state.
do $migration$
begin
 if exists(select 1 from pg_roles where rolname='control_membership_worker') then
  grant select on control.odoo_databases,control.entitlements to control_membership_worker;
 end if;
end
$migration$;
