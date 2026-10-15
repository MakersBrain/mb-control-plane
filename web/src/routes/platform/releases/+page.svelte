<script lang="ts">
	import OperatorGuard from '$lib/components/OperatorGuard.svelte';
	import PlatformNav from '$lib/components/PlatformNav.svelte';
	import StatusBadge from '$lib/components/StatusBadge.svelte';
	import ReleaseBuilds from '$lib/components/ReleaseBuilds.svelte';
	import { formatInstant } from '$lib/format';
	import { releasePresentation } from '$lib/releases';
	import { request } from '$lib/session.svelte';
	import type { ApplicationReleaseResponse } from '$lib/generated/control-api';
	let releases = $state<ApplicationReleaseResponse[]>([]), error = $state(''), loading = $state(true);
	$effect(() => {
		let stopped = false;
		let timer: ReturnType<typeof setTimeout>;
		async function refresh() {
			await load(() => !stopped);
			if (!stopped) timer = setTimeout(refresh, 5000);
		}
		void refresh();
		return () => { stopped = true; clearTimeout(timer); };
	});
	async function load(current = () => true) {
		try { const result = await request<ApplicationReleaseResponse[]>('/v1/platform/releases'); if (current()) { releases = result; error = ''; } }
		catch (cause) { if (current()) error = cause instanceof Error ? cause.message : String(cause); }
		finally { if (current()) loading = false; }
	}
</script>

<svelte:head><title>Application releases · MakersBrain</title></svelte:head>
<OperatorGuard>
	<header class="page-header"><div><p class="eyebrow">Platform administration</p><h1>Application releases</h1><p class="muted">Readiness checks run automatically. Choose a ready release to deploy.</p></div><button class="secondary" onclick={() => load()}>Refresh</button></header>
	<PlatformNav />
	<ReleaseBuilds onImported={() => load()} />
	<h2>Releases</h2>
	{#if error}<p class="error" role="alert">Could not refresh releases: {error}</p>{/if}
	{#if loading}<div class="card empty">Loading releases…</div>{:else}<div class="card table-wrap">{#if releases.length === 0}<div class="empty">No releases added yet. Choose an existing build or start a new build above.</div>{:else}<table><thead><tr><th>Release</th><th>Status</th><th>Affected workshops</th><th>Published</th></tr></thead><tbody>{#each releases as release (release.id)}{@const display = releasePresentation(release.status, release.fleet_state, release.readiness_state, release.fleet_operation_state, release.runtime_availability)}<tr><td><a href={`/platform/releases/${release.id}`}><strong>{release.id}</strong></a></td><td><StatusBadge state={display.tone} label={display.label} /></td><td>{release.affected_workshops}</td><td>{formatInstant(release.published_at)}</td></tr>{/each}</tbody></table>{/if}</div>{/if}
</OperatorGuard>

<style>
	td:first-child{min-width:12rem;overflow-wrap:anywhere}
</style>
