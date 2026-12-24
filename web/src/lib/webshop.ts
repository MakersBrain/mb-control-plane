/** What a workshop's webshop module state means to the person reading it. */
export type WebshopPresence = {
	/** The webshop is installed and serving; its checklist applies. */
	on: boolean;
	label: string;
	/** A state whose badge tone fits, for `StatusBadge`. */
	badge: string;
	title: string;
	detail: string;
	/** What the Modules page offers from here, if anything. */
	action?: string;
};

const OFF: WebshopPresence = {
	on: false,
	label: 'Off',
	badge: 'available',
	title: 'The webshop is off',
	detail: 'This workshop does not sell online. The till, invoices and stock work without it, so there is nothing to set up here.',
	action: 'Turn on the webshop in Modules'
};

const PRESENCE: Record<string, WebshopPresence> = {
	available: OFF,
	enabled: {
		on: true,
		label: 'On',
		badge: 'enabled',
		title: 'The webshop is on',
		detail: 'This workshop can sell online. The checklist shows what it still needs; an unfinished list does not close the shop.',
		action: 'Turn off the webshop in Modules'
	},
	failed: {
		on: false,
		label: 'Not turned on',
		badge: 'failed',
		title: 'The webshop could not be turned on',
		detail: 'The installation failed, so this workshop does not sell online yet.',
		action: 'Try again in Modules'
	},
	restricted: {
		on: false,
		label: 'Off',
		badge: 'available',
		title: 'The webshop was turned off',
		detail: 'The storefront and checkout are closed. Orders, settings and domains are kept.',
		action: 'Turn the webshop back on in Modules'
	},
	unavailable: {
		on: false,
		label: 'Not available',
		badge: 'unavailable',
		title: 'The webshop is not available yet',
		detail: 'The Odoo release this workshop runs does not include it.'
	}
};

const TURNING_ON: WebshopPresence = {
	on: false,
	label: 'Turning on',
	badge: 'installing',
	title: 'The webshop is being turned on',
	detail: 'Odoo is installing it. The checklist appears here when it is done.'
};

const TURNING_OFF: WebshopPresence = {
	on: false,
	label: 'Turning off',
	badge: 'restricting',
	title: 'The webshop is being turned off',
	detail: 'The storefront and checkout are closing. Orders, settings and domains are kept.'
};

export function webshopPresence(state?: string): WebshopPresence {
	if (state === 'requested' || state === 'installing') return TURNING_ON;
	if (state === 'restricting') return TURNING_OFF;
	return PRESENCE[state ?? 'available'] ?? OFF;
}
