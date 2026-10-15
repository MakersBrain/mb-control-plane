<script lang="ts">
	import StatusBadge from '$lib/components/StatusBadge.svelte';
	import { formatInstant } from '$lib/format';
	import { releaseBuildIntent, completeReleaseBuildIntent } from '$lib/release-builds';
	import { canBuildRelease, canStartLocalBuild, localBuildPresentation, type LocalReleaseBuild, type LocalReleaseBuilds } from '$lib/local-release-builds';
	import { request, session } from '$lib/session.svelte';

	let { onImported }: { onImported: () => Promise<void> } = $props();
	let data = $state<LocalReleaseBuilds>();
	let refreshError = $state(''), error = $state(''), notice = $state('');
	let busy = $state(false), pending = $state(false);
	const canOperate = $derived(canBuildRelease(session.me?.platform_roles));
	const canStart = $derived(canStartLocalBuild(data?.configured ?? false, session.me?.platform_roles ?? [], data?.builds ?? [], busy, refreshError));
	const readySeen = new Set<string>();
	const intent = 'local';

	$effect(() => {
		let stopped = false;
		let timer: ReturnType<typeof setTimeout>;
		pending = !!sessionStorage.getItem(`mb:release-build:${intent}`);
		async function refresh() {
			await load(() => !stopped);
			if (!stopped) timer = setTimeout(refresh, 5000);
		}
		void refresh();
		return () => { stopped = true; clearTimeout(timer); };
	});

	async function load(current = () => true) {
		try {
			const next = await request<LocalReleaseBuilds>('/v1/platform/local-release-builds');
			if (!current()) return;
			data = next; refreshError = '';
			const requestId = sessionStorage.getItem(`mb:release-build:${intent}`);
			if (next.builds.some((build) => build.id === requestId)) {
				completeReleaseBuildIntent(sessionStorage, intent); pending = false; error = '';
			}
			let added = false;
			for (const build of next.builds) {
				if (build.status === 'ready' && build.release_id && !readySeen.has(build.id)) {
					readySeen.add(build.id); added = true;
				}
			}
			if (added) await onImported();
		} catch (cause) {
			if (current()) refreshError = cause instanceof Error ? cause.message : String(cause);
		}
	}

	async function start() {
		if (!canStart) return;
		busy = true; error = ''; notice = '';
		try {
			const id = releaseBuildIntent(sessionStorage, intent);
			pending = true;
			const build = await request<LocalReleaseBuild>('/v1/platform/local-release-builds', {
				method: 'POST', headers: { 'idempotency-key': id }, body: JSON.stringify({ request_id: id })
			});
			completeReleaseBuildIntent(sessionStorage, intent); pending = false;
			if (data) data = { ...data, builds: [build, ...data.builds.filter((item) => item.id !== build.id)] };
			if (build.status === 'failed') error = build.error ?? 'The local build failed. Review the build details below.';
			else notice = 'Development build requested. Progress updates below. Open the completed release to review readiness and deploy it.';
		} catch (cause) {
			error = `${cause instanceof Error ? cause.message : String(cause)} Retry this same request to confirm its outcome.`;
		} finally {
			await load(); busy = false;
		}
	}
</script>

{#if data?.configured || refreshError}
	<section class="local-builds" aria-labelledby="local-build-title">
		{#if data?.configured}
			<div class="build-new">
				<div><h3 id="local-build-title">Build locally <span class="development">Development build</span></h3>
					<p class="muted">Build a snapshot of <strong>{data.repository}</strong> in <strong>{data.workspace}</strong>, including uncommitted source changes.</p>
					<p class="muted">The build adds a release here. You choose when to deploy it after readiness checks.</p>
				</div>
				{#if canOperate}<button disabled={!canStart} onclick={start}>{busy ? 'Requesting local build…' : pending ? 'Retry local build request' : 'Build locally'}</button>{/if}
			</div>
			{#if !canOperate}<p class="muted">A release operator or technical administrator can start a development build.</p>{/if}
		{/if}
		{#if notice}<p class="notice" role="status">{notice}</p>{/if}
		{#if error}<p class="error" role="alert">{error}</p>{/if}
		{#if refreshError}<p class="error" role="alert">Could not refresh local builds: {refreshError} <button class="secondary" onclick={() => load()}>Retry refresh</button></p>{/if}
		{#if data?.configured && data.builds.length}
			<ul class="local-jobs" aria-label="Development builds">
				{#each data.builds as build (build.id)}
					{@const display = localBuildPresentation(build.status)}
					<li><div class="job-heading"><strong>Development build</strong><StatusBadge state={display.tone} label={display.label} /><span class="muted">{formatInstant(build.created_at)}</span></div>
						{#if build.error}<p class="error">{build.error}</p>{/if}
						{#if build.release_id}<a href={`/platform/releases/${encodeURIComponent(build.release_id)}`}>Open release {build.release_id}</a>{/if}
						{#if build.base_commit || build.snapshot_digest}<details><summary>Source snapshot</summary>
							{#if build.base_commit}<p>Base commit: <code>{build.base_commit}</code></p>{/if}
							{#if build.dirty !== null}<p>{build.dirty ? 'Includes uncommitted source changes.' : 'Source matched the base commit.'}</p>{/if}
							{#if build.snapshot_digest}<p>Snapshot: <code>{build.snapshot_digest}</code></p>{/if}
						</details>{/if}
					</li>
				{/each}
			</ul>
		{/if}
	</section>
{/if}

<style>
	.local-builds{margin-bottom:1.5rem;padding-bottom:1.5rem;border-bottom:1px solid var(--border,#ddd)}.build-new{display:flex;align-items:center;justify-content:space-between;gap:1rem}.build-new h3,.build-new p{margin:.3rem 0}.build-new button{flex-shrink:0}.development{font-size:.75rem;font-weight:normal;display:inline-block;padding:.15rem .5rem;border:1px solid currentColor;border-radius:1rem;margin-left:.5rem}.local-jobs{list-style:none;padding:0;margin-bottom:0}.local-jobs li{padding:1rem 0;border-top:1px solid var(--border,#ddd)}.job-heading{display:flex;align-items:center;gap:.6rem;flex-wrap:wrap}.local-jobs details{margin-top:.7rem}.local-jobs code,.local-jobs a{overflow-wrap:anywhere}.local-jobs p{margin:.5rem 0}@media(max-width:640px){.build-new{align-items:flex-start;flex-direction:column}}
</style>
