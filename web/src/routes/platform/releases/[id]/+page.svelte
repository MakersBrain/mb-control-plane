<script lang="ts">
	import { page } from '$app/state';
	import OperatorGuard from '$lib/components/OperatorGuard.svelte';
	import PlatformNav from '$lib/components/PlatformNav.svelte';
	import StatusBadge from '$lib/components/StatusBadge.svelte';
	import { formatInstant, sentence } from '$lib/format';
	import { releasePresentation } from '$lib/releases';
	import { request, session } from '$lib/session.svelte';
	import { stepUp } from '$lib/oidc';
	import type { ApplicationReleaseResponse, ReleaseAdoptionCommandResponse } from '$lib/generated/control-api';
	let release = $state<ApplicationReleaseResponse>();
	let notice = $state(''), error = $state(''), refreshError = $state(''), busy = $state(false);
	let dialog: HTMLDialogElement;
	let confirmation = $state<{ id: string; version: number; workshops: number }>();
	const id = $derived(page.params.id ?? '');
	const display = $derived(release ? releasePresentation(release.status) : undefined);
	const confirmationChanged = $derived(!!confirmation && (!display?.deployable || release?.version !== confirmation.version || release?.affected_workshops !== confirmation.workshops));
	$effect(() => {
		const releaseId = id;
		if (!releaseId) return;
		let stopped = false;
		let timer: ReturnType<typeof setTimeout>;
		release = undefined; error = ''; notice = ''; refreshError = ''; confirmation = undefined;
		dialog?.close();
		async function refresh() {
			await load(releaseId, () => !stopped);
			if (!stopped) timer = setTimeout(refresh, 5000);
		}
		void refresh();
		return () => { stopped = true; clearTimeout(timer); };
	});
	async function load(releaseId: string, current = () => id === releaseId) {
		try {
			const next = await request<ApplicationReleaseResponse>(`/v1/platform/releases/${releaseId}`);
			if (current()) { release = next; refreshError = ''; }
		} catch (cause) { if (current()) refreshError = cause instanceof Error ? cause.message : String(cause); }
	}
	function confirmDeployment() {
		if (!release || !display?.deployable) return;
		confirmation = { id: release.id, version: release.version, workshops: release.affected_workshops };
		dialog.showModal();
	}
	async function deploy() {
		const target = confirmation;
		if (!target || busy || confirmationChanged || !session.me?.recent_strong_authentication) return;
		busy = true; error = ''; notice = ''; dialog.close();
		try {
			await request<ReleaseAdoptionCommandResponse>(`/v1/platform/releases/${target.id}/adopt`, {
				method: 'POST',
				headers: { 'idempotency-key': crypto.randomUUID(), 'if-match': `"release-${target.id}-v${target.version}"` },
				body: JSON.stringify({ confirmation: target.id })
			});
			if (id === target.id) notice = 'Deployment requested. This page updates every five seconds.';
		} catch (cause) {
			if (id === target.id) {
				const message = cause instanceof Error ? cause.message : String(cause);
				error = message === 'internal' ? 'The server could not process this request. Please try again shortly.' : message;
			}
		} finally { await load(target.id); busy = false; }
	}
</script>

<svelte:head><title>{id} · Releases · MakersBrain</title></svelte:head>
<OperatorGuard>
	<header class="page-header"><div><p class="eyebrow">Application release</p><h1>{id}</h1><p class="muted">Deploy once and follow progress here.</p></div><a class="button secondary" href="/platform/releases">All releases</a></header>
	<PlatformNav />
	{#if notice}<p class="notice" role="status">{notice}</p>{/if}
	{#if error}<p class="error" role="alert">{error}</p>{/if}
	{#if refreshError}<p class="error" role="alert">Could not refresh: {refreshError} <button class="secondary" onclick={() => load(id)}>Refresh</button></p>{/if}
	{#if release && display}
		<section class="card readiness">
			<div class="row"><h2>{display.label}</h2><StatusBadge state={display.tone} label={display.label} /></div>
			<p>{release.affected_workshops} workshop{release.affected_workshops === 1 ? '' : 's'} affected · Published {formatInstant(release.published_at)}{#if release.activated_at} · Activated {formatInstant(release.activated_at)}{/if}</p>
			{#if release.status === 'failed' && release.failure}<p class="error">The last deployment failed and every workshop was restored: {release.failure}</p>{/if}
			{#if release.status === 'upgrading'}
				<p class="muted">Workshops are in maintenance while the platform snapshots and upgrades each database. Any failure restores every snapshot and the previous release. You can close this page.</p>
				{#if release.operation_state}<p class="muted">Operation: {sentence(release.operation_state)}. See <a href="/platform/operations">operations</a> for details.</p>{/if}
			{:else if display.deployable}
				<p class="muted">Deployment puts every workshop in maintenance, snapshots each database, runs the upgrade and checks each workshop. If any step fails, every snapshot and the previous release are restored.</p>
				{#if !session.me?.recent_strong_authentication}<p>Authenticate again to deploy this release.</p><button class="secondary" onclick={() => stepUp(`/platform/releases/${id}`)}>Authenticate again with MFA</button>{/if}
				<button disabled={busy || !!refreshError || !session.me?.recent_strong_authentication} onclick={confirmDeployment}>{release.status === 'retained' ? 'Roll back to this release' : 'Deploy release'}</button>
			{/if}
		</section>
		<details class="card technical"><summary>Release technical details</summary><dl>
			<dt>Internal state</dt><dd>{release.status}</dd>
			<dt>Odoo image</dt><dd><code>{release.odoo_image}</code></dd>
			<dt>Source commit</dt><dd><code>{release.source_commit ?? 'Not recorded'}</code></dd>
			<dt>Capability registry</dt><dd>Version {release.capability_registry_version}</dd>
		</dl></details>
	{:else if !refreshError}<div class="card empty">Loading release…</div>{/if}
	<dialog bind:this={dialog} aria-labelledby="deploy-title">
		<h2 id="deploy-title">Deploy release?</h2>
		{#if confirmation}<p><strong>{confirmation.id}</strong></p><p>{confirmation.workshops === 0 ? 'Make this the release for new workshops.' : `Upgrade ${confirmation.workshops} workshop${confirmation.workshops === 1 ? '' : 's'}. Workshops are unavailable while the upgrade runs.`}</p>{/if}
		<!-- Polling can invalidate the scope while this dialog is open. -->
		{#if confirmationChanged}<p role="status">The release or the affected workshops changed. Cancel and review the updated release before confirming again.</p>{/if}
		<div class="dialog-actions"><button class="secondary" onclick={() => dialog.close()}>Cancel</button><button disabled={busy || !!refreshError || !session.me?.recent_strong_authentication || confirmationChanged} onclick={deploy}>Deploy release</button></div>
	</dialog>
</OperatorGuard>

<style>
	.page-header > div{min-width:0}.page-header h1{overflow-wrap:anywhere}dialog p{overflow-wrap:anywhere}
	.readiness h2{margin:0}.readiness button{margin-right:.5rem}.technical{margin-top:1rem}summary{cursor:pointer;font-weight:600}dl{display:grid;gap:.3rem;margin-bottom:0}dt{color:var(--muted,#64748b);font-size:.85rem}dd{margin:0 0 .5rem;overflow-wrap:anywhere}dialog{border:1px solid #cbd5e1;border-radius:1rem;padding:1.5rem;max-width:32rem;width:calc(100% - 2rem);color:inherit;background:var(--surface,#fff)}dialog::backdrop{background:#0f172a80}.dialog-actions{display:flex;justify-content:flex-end;gap:.75rem;margin-top:1.5rem}
</style>
