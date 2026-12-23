// A release is one Odoo image. Deploying it upgrades every workshop in one run
// and restores every snapshot automatically if any step fails.
export function releasePresentation(status: string): { label: string; tone: string; deployable: boolean } {
	if (status === 'active') return { label: 'Selected release', tone: 'active', deployable: false };
	if (status === 'upgrading') return { label: 'Deploying', tone: 'in_flight', deployable: false };
	if (status === 'published') return { label: 'Ready to deploy', tone: 'ready', deployable: true };
	// Deploying a previous release again is how an operator rolls back by hand.
	if (status === 'retained') return { label: 'Previous release', tone: 'retained', deployable: true };
	if (status === 'failed') return { label: 'Failed, rolled back', tone: 'failed', deployable: true };
	return { label: 'Needs attention', tone: 'failed', deployable: false };
}
