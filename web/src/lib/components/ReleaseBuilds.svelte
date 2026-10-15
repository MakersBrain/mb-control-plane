<script lang="ts">
	import LocalReleaseBuilds from '$lib/components/LocalReleaseBuilds.svelte';
	import { canBuildRelease } from '$lib/local-release-builds';
	import StatusBadge from '$lib/components/StatusBadge.svelte';
	import { formatInstant } from '$lib/format';
	import { buildPresentation, releaseBuildIntent, completeReleaseBuildIntent } from '$lib/release-builds';
	import { request, session } from '$lib/session.svelte';

	type Build = { id: number; head_sha: string; status: string; conclusion?: string | null; html_url: string; created_at: string; importable: boolean };
	type BuildRequest = { id: string; status: string; run_id?: number | null; error?: string | null };
	type Builds = { configured: boolean; repository?: string | null; workflow?: string | null; branch?: string | null; builds: Build[]; requests: BuildRequest[] };
	let { onImported }: { onImported: () => Promise<void> } = $props();
	let data = $state<Builds>(), loading = $state(true), refreshError = $state('');
	let busy = $state(''), error = $state(''), notice = $state('');
	let pendingBuild = $state(false);
	const canOperate = $derived(canBuildRelease(session.me?.platform_roles));

	$effect(() => {
		let stopped = false;
		let timer: ReturnType<typeof setTimeout>;
		pendingBuild = !!sessionStorage.getItem('mb:release-build:dispatch');
		async function refresh() {
			await load(() => !stopped);
			if (!stopped) timer = setTimeout(refresh, 5000);
		}
		void refresh();
		return () => { stopped = true; clearTimeout(timer); };
	});
	async function load(current = () => true) {
		try {
			const next = await request<Builds>('/v1/platform/release-builds');
			if (current()) {
				data = next; refreshError = '';
				const pending = sessionStorage.getItem('mb:release-build:dispatch');
				const resolved = next.requests.find((item) => item.id === pending && ['submitted', 'linked', 'rejected'].includes(item.status));
				if (resolved) {
					completeReleaseBuildIntent(sessionStorage, 'dispatch'); pendingBuild = false;
					if (resolved.status === 'rejected') error = resolved.error ?? 'The build request was rejected.';
					else { error = ''; notice = 'Build request confirmed. Progress updates below.'; }
				}
			}
		} catch (cause) { if (current()) refreshError = cause instanceof Error ? cause.message : String(cause); }
		finally { if (current()) loading = false; }
	}
	async function startBuild() {
		if (busy || !canOperate || !data?.configured) return;
		busy = 'dispatch'; error = ''; notice = '';
		try {
			const id = releaseBuildIntent(sessionStorage, 'dispatch');
			pendingBuild = true;
			const result = await request<BuildRequest>('/v1/platform/release-builds', {
				method: 'POST', headers: { 'idempotency-key': id }, body: JSON.stringify({ request_id: id })
			});
			if (['submitted', 'linked', 'rejected'].includes(result.status)) {
				completeReleaseBuildIntent(sessionStorage, 'dispatch'); pendingBuild = false;
			}
			if (result.status === 'rejected') error = result.error ?? 'The build request was rejected. Review the CI connection before trying again.';
			else if (result.status === 'uncertain' || result.status === 'dispatching') notice = 'The build request is awaiting confirmation. Progress updates automatically. Retrying checks this same request.';
			else notice = 'Build requested. Progress updates below. When it completes, add it as a release.';
		} catch (cause) {
			error = `${cause instanceof Error ? cause.message : String(cause)} Retry the same build request to check its outcome.`;
		} finally { await load(); busy = ''; }
	}
	async function importBuild(build: Build) {
		if (busy || !canOperate || !build.importable || !data?.configured) return;
		busy = String(build.id); error = ''; notice = '';
		try {
			const id = releaseBuildIntent(sessionStorage, `import:${build.id}`);
			await request(`/v1/platform/release-builds/${build.id}/import`, {
				method: 'POST', headers: { 'idempotency-key': id }
			});
			completeReleaseBuildIntent(sessionStorage, `import:${build.id}`);
			notice = 'Release added. Readiness checks run automatically; follow the release below to deploy it.';
			await onImported();
		} catch (cause) {
			error = `${cause instanceof Error ? cause.message : String(cause)} You can retry adding this build safely.`;
		} finally { await load(); busy = ''; }
	}
</script>

<section class="card release-builds" aria-labelledby="add-release-title">
	<div class="section-header"><div><h2 id="add-release-title">Add release</h2><p class="muted">Choose a build or start a new one, then deploy after readiness checks pass.</p></div></div>
	<LocalReleaseBuilds {onImported} />
	{#if notice}<p class="notice" role="status">{notice}</p>{/if}
	{#if error}<p class="error" role="alert">{error}</p>{/if}
	{#if refreshError}<p class="error" role="alert">Could not refresh builds: {refreshError} <button class="secondary" onclick={() => load()}>Retry refresh</button></p>{/if}
	{#if loading}<p class="muted">Loading available builds…</p>
	{:else if data && !data.configured}
		<p>CI builds are not connected to this environment yet. A platform administrator must configure the GitHub repository, release workflow, branch, and credentials before builds can be started or added here.</p>
	{:else if data}
		<div class="build-new"><div><h3>Build in CI</h3><p class="muted">Build the latest commit on <strong>{data.branch}</strong> in {data.repository}.</p></div>{#if canOperate}<button disabled={!!busy || !!refreshError} onclick={startBuild}>{busy === 'dispatch' ? 'Requesting build…' : pendingBuild ? 'Retry build request' : 'Start CI build'}</button>{/if}</div>
		{#if !canOperate}<p class="muted">A release operator or technical administrator can start or add CI builds.</p>{/if}
		{#if data.requests.length > 0}<ul class="build-requests" aria-label="Build requests">{#each data.requests.slice(0, 5) as item (item.id)}<li><strong>{item.run_id ? `Build #${item.run_id}` : 'Build request'}</strong> · {item.status.replaceAll('_', ' ')}{#if item.error}<p class="error">{item.error}</p>{/if}</li>{/each}</ul>{/if}
		<h3>Existing builds</h3>
		{#if data.builds.length === 0}<p class="muted">No builds are available yet. Start a new build above; it will appear here automatically.</p>
		{:else}<div class="table-wrap"><table><thead><tr><th>Build</th><th>Status</th><th>Started</th><th>Release</th></tr></thead><tbody>
		{#each data.builds as build (build.id)}{@const display = buildPresentation(build.status, build.conclusion)}<tr>
			<td><a href={build.html_url} target="_blank" rel="noreferrer">Build #{build.id}</a><div class="muted"><code>{build.head_sha.slice(0, 12)}</code></div></td>
			<td><StatusBadge state={display.tone} label={display.label} /></td><td>{formatInstant(build.created_at)}</td>
			<td>{#if build.importable && canOperate}<button class="secondary" disabled={!!busy || !!refreshError} onclick={() => importBuild(build)}>{busy === String(build.id) ? 'Adding release…' : 'Add as release'}</button>
			{:else if build.importable}<span class="muted">Available for a release operator to add.</span>
			{:else if build.status === 'completed' && build.conclusion === 'success'}<p class="muted unavailable">Release metadata is missing or expired. Start a new build with the updated release workflow.</p>
			{:else}<span class="muted">{build.status === 'completed' ? 'A successful build is required.' : 'Available when the build succeeds.'}</span>{/if}</td>
		</tr>{/each}</tbody></table></div>{/if}
	{/if}
</section>

<style>
	.release-builds{margin-bottom:1.5rem}.release-builds h2{margin-top:0}.build-new{display:flex;align-items:center;justify-content:space-between;gap:1rem;margin-bottom:1rem}.build-new h3,.build-new p{margin:.3rem 0}.build-new button{flex-shrink:0}.build-requests{padding-left:1.2rem}.unavailable{max-width:24rem;margin:0}.table-wrap{overflow-x:auto}@media(max-width:640px){.build-new{align-items:flex-start;flex-direction:column}}
</style>
