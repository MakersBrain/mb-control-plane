export function releasePresentation(status: string, fleet?: string | null, readiness?: string | null, fleetOperation?: string | null, availability?: string | null): { label: string; tone: string; message?: string } {
	if (status === 'retained') return { label: 'Previous release', tone: 'retained' };
	if (status === 'active' && availability === 'quarantined') return { label: 'Recovery required', tone: 'failed', message: 'The shared runtime is quarantined. The selected release is not serving workshops.' };
	if (status === 'active' && availability === 'maintenance') return { label: 'Maintenance', tone: 'in_flight', message: 'A shared runtime operation is in progress.' };
	if (status === 'active') return { label: 'Selected release', tone: 'active', message: 'This is the selected release. Service availability is reported separately.' };
	if (status === 'failed' || fleet === 'failed' || fleet === 'paused'
		|| ['dead_letter', 'awaiting_reconciliation'].includes(readiness ?? '')
		|| ['dead_letter', 'awaiting_reconciliation'].includes(fleetOperation ?? '')) return { label: 'Needs attention', tone: 'failed' };
	if (fleet === 'preparing' || fleet === 'activating') return { label: 'Deploying', tone: 'in_flight' };
	if (fleet === 'preflighting') return { label: 'Checking', tone: 'in_flight' };
	// An existing run is never an invitation to submit a second deployment.
	if (fleet) return { label: 'Needs attention', tone: 'failed' };
	if (readiness === 'pending') return { label: 'Waiting for checks', tone: 'pending', message: 'Readiness checks are queued and have not started yet. They will run automatically; this page updates every five seconds.' };
	if (readiness === 'in_flight') return { label: 'Checking', tone: 'in_flight' };
	if (status === 'prepared') return { label: 'Ready to deploy', tone: 'ready' };
	if (['candidate', 'preflighting', 'canary'].includes(status)) return { label: 'Checking', tone: 'in_flight' };
	return { label: 'Needs attention', tone: 'failed' };
}

export function workshopPresentation(state: string) {
	if (state === 'active') return { label: 'Selected release', tone: 'active' };
	if (state === 'failed') return { label: 'Needs attention', tone: 'failed' };
	if (state === 'restoring') return { label: 'Restoring', tone: 'in_flight' };
	if (state === 'rolled_back') return { label: 'Restored', tone: 'ready' };
	if (state === 'prepared') return { label: 'Awaiting activation', tone: 'in_flight' };
	if (state === 'superseded') return { label: 'Previous release', tone: 'retained' };
	if (state === 'pending') return { label: 'Queued', tone: 'pending' };
	if (['isolating', 'backing_up', 'upgrading', 'verifying'].includes(state)) return { label: 'Deploying', tone: 'in_flight' };
	return { label: 'Needs attention', tone: 'failed' };
}
