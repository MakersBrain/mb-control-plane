-- Development-only: one active application release so workshops can be created
-- against the fixture driver, which cannot run a real release upgrade.
-- Idempotent; does nothing once any release is active.
insert into control.application_releases (
    id, odoo_image, capability_registry_version, status, activated_at
)
select 'odoo-2000.01.01-0000000', 'mb-odoo:dev', registry.version, 'active', now()
from control.capability_registry_versions registry
where registry.active
  and not exists (select 1 from control.application_releases where status = 'active');
