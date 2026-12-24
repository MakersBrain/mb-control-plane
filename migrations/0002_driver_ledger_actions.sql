-- The deployment driver records each request with its action, idempotency key
-- and digest only: a process lock, not a database lease, keeps two attempts
-- apart. Two checks from the old leased executor still rejected its rows.

-- Demanded lease columns the driver no longer writes, so every Odoo release
-- was refused before it started.
ALTER TABLE control.deployment_driver_operations
    DROP CONSTRAINT deployment_driver_operations_release_binding_check;

-- Did not know the maintenance actions, so every restore into a workshop was
-- refused at its first step.
ALTER TABLE control.deployment_driver_operations
    DROP CONSTRAINT deployment_driver_operations_action_check;
ALTER TABLE control.deployment_driver_operations
    ADD CONSTRAINT deployment_driver_operations_action_check CHECK (action IN (
        'provision', 'reconcile', 'lifecycle', 'release', 'erasure', 'resume',
        'restrict', 'carrier-secret', 'carrier-secret-delete', 'route-project',
        'route-maintenance-enter', 'route-maintenance-exit'
    ));
