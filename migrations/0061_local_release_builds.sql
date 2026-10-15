-- The public API admits commands; only the dedicated development runner progresses them.
create table control.local_release_builds (
    id uuid primary key,
    idempotency_key text not null unique,
    workspace text not null check (workspace ~ '^[a-z0-9-]{1,63}$'),
    actor_id uuid not null,
    status text not null default 'queued' check (status in ('queued','snapshotting','building','checking','ready','failed')),
    snapshot_digest text check (snapshot_digest ~ '^sha256:[0-9a-f]{64}$'),
    base_commit text check (base_commit ~ '^[0-9a-f]{40,64}$'),
    dirty boolean,
    release_id text references control.application_releases(id),
    error text check (length(error)<=2000),
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now(),
    check (status<>'ready' or (release_id is not null and snapshot_digest is not null and base_commit is not null and dirty is not null))
);
create index local_release_builds_workspace_queue on control.local_release_builds(workspace,created_at) where status='queued';

-- Exposes only release construction inputs, never tenant identities or database references.
create function control.local_release_build_inputs() returns jsonb
language sql stable security definer set search_path=pg_catalog,control as $$
select jsonb_build_object(
    'capability_registry_version',(select version from control.capability_registry_versions where active),
    'upgradeable_from',coalesce((select jsonb_agg(release_id order by release_id) from
        (select distinct release_id from control.tenant_release_adoptions where state='active') sources),'[]'::jsonb),
    'schema_epoch',coalesce((select max(r.schema_epoch) from control.application_releases r where r.status='active'),1)
);
$$;
revoke all on function control.local_release_build_inputs() from public;
do $$ begin
    if exists(select 1 from pg_roles where rolname='control_local_builder') then
    grant usage on schema control to control_local_builder;
    grant select on control.local_release_builds to control_local_builder;
    grant update(status,snapshot_digest,base_commit,dirty,release_id,error,updated_at) on control.local_release_builds to control_local_builder;
    grant execute on function control.local_release_build_inputs() to control_local_builder;
    end if;
    if exists(select 1 from pg_roles where rolname='control_api') then
        grant select on control.local_release_builds to control_api;
        grant insert(id,idempotency_key,workspace,actor_id) on control.local_release_builds to control_api;
    end if;
end $$;
