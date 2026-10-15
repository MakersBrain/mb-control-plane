-- Development-only: one active application release so workshops can be created
-- against the fixture driver, which cannot build or publish real releases.
-- Idempotent; does nothing once any release is active.
insert into control.application_releases (
    id, source_commit, odoo_version, odoo_subject_digest, extension_subject_digest,
    odoo_runtime, extension_bundle, pair_qualifications, manifest_digest, addon_versions,
    compatibility, bridge_contract, schema_epoch, change_class, required_postconditions,
    manifest, signature_bundle_ref, extension_signature_ref, sbom_ref, published_at,
    publication_idempotency_key, publication_request_digest, status
)
select
    'odoo-2000.01.01-0000000', repeat('d', 40), '19.0',
    'sha256:' || repeat('d', 64), 'sha256:' || repeat('d', 64),
    '{}', '{}', '[{}]', 'sha256:' || repeat('d', 64), '{}',
    '{}', 'mb_control/v1', 1, 'A', '[]',
    jsonb_build_object('capability_registry_version', registry.version),
    'oci://dev/signature', 'oci://dev/extension-signature', 'oci://dev/sbom', now(),
    'odoo-2000.01.01-0000000', decode(repeat('07', 32), 'hex'), 'active'
from control.capability_registry_versions registry
where registry.active
  and not exists (select 1 from control.application_releases where status = 'active');
