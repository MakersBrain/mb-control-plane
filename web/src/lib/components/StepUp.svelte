<script lang="ts">
	import type { Snippet } from 'svelte';
	import { page } from '$app/state';
	import { stepUp } from '$lib/oidc';
	import { session } from '$lib/session.svelte';

	/** Shows its content only after a recent passkey or MFA check, and offers one until then. */
	let { action, children }: { action: string; children: Snippet } = $props();
</script>

{#if session.me?.recent_strong_authentication}
	{@render children()}
{:else}
	<p>To {action}, first confirm it is you with your passkey. You come back to this page.</p>
	<div><button class="secondary" type="button" onclick={() => stepUp(page.url.pathname)}>Authenticate again with MFA</button></div>
{/if}
