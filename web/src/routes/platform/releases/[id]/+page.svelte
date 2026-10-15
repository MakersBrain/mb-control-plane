<script lang="ts">
	import { page } from '$app/state';
	import OperatorGuard from '$lib/components/OperatorGuard.svelte';
	import PlatformNav from '$lib/components/PlatformNav.svelte';
	import StatusBadge from '$lib/components/StatusBadge.svelte';
	import { formatInstant, sentence } from '$lib/format';
	import { releasePresentation, workshopPresentation } from '$lib/releases';
	import { request, session } from '$lib/session.svelte';
	import { stepUp } from '$lib/oidc';
	import type { ApplicationReleaseDetailResponse, TenantReleaseAdoptionResponse } from '$lib/generated/control-api';
	let release = $state<ApplicationReleaseDetailResponse>(), tenants = $state<TenantReleaseAdoptionResponse[]>([]);
	let notice = $state('');
	let error = $state(''), refreshError = $state(''), busy = $state(false);
	let dialog: HTMLDialogElement;
	let confirmation = $state<{ id: string; version: number; workshops: number }>();
	const id = $derived(page.params.id ?? '');
	const display = $derived(release ? releasePresentation(release.status, release.fleet_state, release.readiness_state, release.fleet_operation_state, release.runtime_availability) : undefined);
	const ready = $derived(display?.label === 'Ready to deploy' && !release?.fleet_state);
	const confirmationChanged = $derived(!!confirmation && (!ready || release?.version !== confirmation.version || release?.affected_workshops !== confirmation.workshops));
	const completed = $derived(tenants.filter((tenant) => ['active', 'superseded'].includes(tenant.state)).length);
	const attention = $derived(tenants.filter((tenant) => ['failed', 'restoring', 'rolled_back'].includes(tenant.state)).length);
	const inProgress = $derived(tenants.length - completed - attention);
	$effect(() => {
		const releaseId = id;
		if (!releaseId) return;
		let stopped = false;
		let timer: ReturnType<typeof setTimeout>;
		release = undefined; tenants = []; error = ''; notice = ''; refreshError = ''; confirmation = undefined;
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
			const [next, nextTenants] = await Promise.all([
				request<ApplicationReleaseDetailResponse>(`/v1/platform/releases/${releaseId}`),
				request<TenantReleaseAdoptionResponse[]>(`/v1/platform/releases/${releaseId}/tenants`)
			]);
			if (current()) { release = next; tenants = nextTenants; refreshError = ''; }
		} catch (cause) { if (current()) refreshError = cause instanceof Error ? cause.message : String(cause); }
	}
	function confirmDeployment() {
		if (!release || !ready) return;
		confirmation = { id: release.id, version: release.version, workshops: release.affected_workshops };
		dialog.showModal();
	}
	async function mutate(action: 'preflight' | 'adopt') {
		if (!release || busy) return;
		const target = action === 'adopt' ? confirmation : { id: release.id, version: release.version };
		if (!target || (action === 'adopt' && (confirmationChanged || !session.me?.recent_strong_authentication))) return;
		busy = true; error = ''; notice = ''; dialog.close();
		try {
			const result = await request<{ message?: string }>(`/v1/platform/releases/${target.id}/${action}`, {
				method: 'POST',
				headers: { 'idempotency-key': crypto.randomUUID(), 'if-match': `"release-${target.id}-v${target.version}"` },
				body: action === 'adopt' ? JSON.stringify({ confirmation: target.id }) : undefined
			});
			if (id === target.id) notice = result.message ?? (action === 'adopt' ? 'Deployment requested. Follow progress below.' : 'Readiness checks requested.');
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
	<header class="page-header"><div><p class="eyebrow">Application release</p><h1>{id}</h1><p class="muted">Review readiness, deploy once, and follow workshop progress here.</p></div><a class="button secondary" href="/platform/releases">All releases</a></header>
	<PlatformNav />
	{#if notice}<p class="notice" role="status">{notice}</p>{/if}
	{#if error}<p class="error" role="alert">{error}</p>{/if}
	{#if refreshError}<p class="error" role="alert">Could not refresh progress: {refreshError} <button class="secondary" onclick={() => load(id)}>Refresh</button></p>{/if}
	{#if release && display}
		<section class="card readiness">
			<div class="row"><h2>{display.label}</h2><StatusBadge state={display.tone} label={display.label} /></div>
			<p>{release.affected_workshops} workshop{release.affected_workshops === 1 ? '' : 's'} affected · Published {formatInstant(release.published_at)}</p>
			{#if release.readiness_failure}<p class="error">{release.readiness_failure}</p>{/if}
			{#if ready}
				<p class="muted">Artifact checks passed. Deployment first rehearses the migration on an isolated workshop copy while the current release keeps serving. Workshops are then backed up before upgrade.</p>
				{#if !session.me?.recent_strong_authentication}<p>Authenticate again to deploy this release.</p><button class="secondary" onclick={() => stepUp(`/platform/releases/${id}`)}>Authenticate again with MFA</button>{/if}
				<button disabled={busy || !!refreshError || !session.me?.recent_strong_authentication} onclick={confirmDeployment}>Deploy release</button>
			{:else if display.label === 'Waiting for checks'}
				<p class="muted">{display.message}</p>
			{:else if display.label === 'Checking'}
				<p class="muted">Readiness checks run automatically. This page updates every five seconds; you can close it while checks continue.</p>
			{:else if display.label === 'Deploying'}
				<p class="muted">Deployment is running. Progress updates automatically; you can close this page.</p>
			{:else if display.label === 'Needs attention'}
				{#if release.fleet_operation_state === 'awaiting_reconciliation'}<p class="notice" role="status">Deployment needs recovery to verify what completed before it can continue.</p>{/if}
				<p>Review the affected workshops and <a href="/platform/operations">operations</a> before continuing.</p>
			{:else if release.status === 'active'}<p class="muted">{display.message}</p>{/if}
			{#if release.status === 'candidate' && !release.readiness_state}<button class="secondary" disabled={busy || !session.me?.recent_strong_authentication} onclick={() => mutate('preflight')}>Check readiness now</button>{/if}
		</section>
		<section class="section">
			<div class="section-header"><div><h2>Workshop progress</h2><p class="muted">{completed} completed · {inProgress} in progress · {attention} requiring attention</p></div></div>
			{#if attention > 0}<p class="notice">Retry is unavailable for failed workshops. A platform operator must restore the verified backup or complete a forward repair before deployment can continue.</p>{/if}
			<div class="card table-wrap">{#if tenants.length === 0}<div class="empty">{release.affected_workshops === 0 ? 'No existing workshops need upgrading. Deployment prepares the runtime for new workshops.' : 'Workshop deployment has not started.'}</div>{:else}
				<table><thead><tr><th>Workshop</th><th>Status</th><th>Details</th><th>Updated</th></tr></thead><tbody>
				{#each tenants as tenant (tenant.database_id)}{@const state = workshopPresentation(tenant.state)}
					<tr><td><a href={`/platform/workshops/${tenant.workshop_id}`}>{tenant.workshop_name}</a></td><td><StatusBadge state={state.tone} label={state.label} /></td><td>
						{#if tenant.state === 'failed'}<p class="error">Deployment stopped. Restore the backup or arrange a forward repair.</p>{:else if tenant.state === 'restoring'}<p>Recovery is in progress.</p>{:else if tenant.state === 'rolled_back'}<p>Restored to the previous release. Review recovery before deploying again.</p>{/if}
						<details><summary>Technical details</summary><dl><dt>Phase</dt><dd>{sentence(tenant.state)}</dd><dt>Previous release</dt><dd>{tenant.source_release_id ?? 'Initial release'}</dd><dt>Recovery reference</dt><dd>{tenant.backup_recovery_id ?? 'Not available yet'}</dd>{#if tenant.failure_class}<dt>Failure</dt><dd>{sentence(tenant.failure_class)}</dd>{/if}{#if tenant.operation_id}<dt>Operation</dt><dd>{tenant.operation_id}</dd>{/if}</dl></details>
					</td><td>{formatInstant(tenant.updated_at)}</td></tr>
				{/each}</tbody></table>{/if}</div>
		</section>
		<details class="card technical"><summary>Release technical details</summary><dl>
			<dt>Internal state</dt><dd>{release.status}</dd><dt>Fleet phase</dt><dd>{release.fleet_state ?? 'Not started'}</dd><dt>Change class</dt><dd>{release.change_class}</dd><dt>Schema epoch</dt><dd>{release.schema_epoch}</dd>
			<dt>Odoo subject</dt><dd><code>{release.odoo_subject_digest}</code></dd><dt>Extension subject</dt><dd><code>{release.extension_subject_digest}</code></dd><dt>Release manifest</dt><dd><code>{release.manifest_digest}</code></dd><dt>Source commit</dt><dd><code>{release.source_commit}</code></dd>
		</dl></details>
	{:else if !refreshError}<div class="card empty">Loading release…</div>{/if}
	<dialog bind:this={dialog} aria-labelledby="deploy-title">
		<h2 id="deploy-title">Deploy release?</h2>
		{#if confirmation}<p><strong>{confirmation.id}</strong></p><p>{confirmation.workshops === 0 ? 'Prepare this release for new workshops.' : `Deploy to ${confirmation.workshops} workshop${confirmation.workshops === 1 ? '' : 's'}. Workshops may be temporarily unavailable during their upgrade.`}</p>{/if}
		<p class="muted">The platform checks readiness again before deployment begins.</p>
		<!-- Polling can invalidate the scope while this dialog is open. -->
		{#if confirmationChanged}<p role="status">Release readiness or the affected workshops changed. Cancel and review the updated release before confirming again.</p>{/if}
		<div class="dialog-actions"><button class="secondary" onclick={() => dialog.close()}>Cancel</button><button disabled={busy || !ready || !!refreshError || !session.me?.recent_strong_authentication || confirmationChanged} onclick={() => mutate('adopt')}>Deploy release</button></div>
	</dialog>
</OperatorGuard>

<style>
	.page-header > div{min-width:0}.page-header h1{overflow-wrap:anywhere}dialog p{overflow-wrap:anywhere}
	.readiness h2{margin:0}.readiness button{margin-right:.5rem}.technical{margin-top:1rem}summary{cursor:pointer;font-weight:600}dl{display:grid;gap:.3rem;margin-bottom:0}dt{color:var(--muted,#64748b);font-size:.85rem}dd{margin:0 0 .5rem;overflow-wrap:anywhere}td p{max-width:26rem;margin-top:0}dialog{border:1px solid #cbd5e1;border-radius:1rem;padding:1.5rem;max-width:32rem;width:calc(100% - 2rem);color:inherit;background:var(--surface,#fff)}dialog::backdrop{background:#0f172a80}.dialog-actions{display:flex;justify-content:flex-end;gap:.75rem;margin-top:1.5rem}
</style>
