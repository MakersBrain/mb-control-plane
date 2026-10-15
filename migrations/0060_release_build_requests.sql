-- Dispatch is claimed before contacting GitHub. Ambiguous outcomes are never retried.
create table control.release_build_requests (
 id uuid primary key,
 idempotency_key text not null unique,
 repository text not null,
 workflow text not null,
 branch text not null,
 actor_id uuid not null,
 status text not null check(status in ('dispatching','submitted','uncertain','rejected','linked')),
 run_id bigint,
 error text,
 created_at timestamptz not null default now(),
 updated_at timestamptz not null default now()
);
do $$ begin
 if exists(select 1 from pg_roles where rolname='control_api') then
  grant select,insert,update on control.release_build_requests to control_api;
 end if;
end $$;
