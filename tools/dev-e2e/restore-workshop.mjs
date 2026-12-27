// Restores a workshop from a backup through the real UI and proves the data came
// back: a product and its photo from before the backup return, and a product
// added after it is gone. See docs/runbooks/restore-test.md.
//
//   DOMAIN=staging.makersbrain.net EMAIL=... PASSWORD_FILE=... \
//     CHROME=$(which chromium) node tools/dev-e2e/restore-workshop.mjs [slug]
//
// The account owns the workshop, which is created when it does not exist yet.
// Never point this at a workshop someone uses: it deletes and adds products.
// CDP_URL=http://127.0.0.1:9333 uses a Chrome that is already running with
// remote debugging, instead of starting one.
import { readFileSync } from 'node:fs';
import { chromium } from 'playwright-core';

const required = (name) => {
	if (!process.env[name]) throw new Error(`${name} is required`);
	return process.env[name];
};
const domain = required('DOMAIN');
const email = required('EMAIL');
const password = readFileSync(required('PASSWORD_FILE'), 'utf8').trim();
const slug = process.argv[2] ?? 'restore-test';
const web = `https://control.${domain}`;
const odoo = `https://${slug}.${domain}`;
const auth = `https://auth.${domain}`;
if (!/(^|\.)staging\./.test(domain)) throw new Error('this test only runs against staging');

const minutes = (count) => count * 60_000;
const stamp = new Date().toISOString().slice(0, 19);
const kept = `Before backup ${stamp}`;
const added = `After backup ${stamp}`;
const label = `Restore test ${stamp}`;
const started = Date.now();
const log = (text) => console.log(`${String(Math.round((Date.now() - started) / 1000)).padStart(4)} s  ${text}`);

const browser = process.env.CDP_URL
	? await chromium.connectOverCDP(process.env.CDP_URL)
	: await chromium.launch({ headless: true, ...(process.env.CHROME ? { executablePath: process.env.CHROME } : {}) });
const context = browser.contexts()[0] ?? (await browser.newContext());
const page = context.pages()[0] ?? (await context.newPage());
page.setDefaultTimeout(30_000);

/** Answers the sign-in server until the browser is back where `arrived` says. */
async function signIn(arrived) {
	const mail = page.locator('input[name=email]:visible');
	const secret = page.locator('input[type=password]:visible');
	for (const end = Date.now() + minutes(1); Date.now() < end; await page.waitForTimeout(500)) {
		const url = new URL(page.url());
		if (arrived(url)) return;
		if (url.origin !== auth) continue;
		if (await secret.count()) {
			if (await secret.inputValue()) continue;
			await secret.fill(password);
		} else if ((await mail.count()) && (await mail.isEditable())) {
			await mail.fill(email);
		} else continue;
		await page.keyboard.press('Enter');
	}
	throw new Error(`sign-in did not finish at ${page.url().split('?')[0]}`);
}

async function openControlPanel(path = '/') {
	await page.goto(web + path);
	const ready = page.getByRole('button', { name: 'Sign out' });
	const login = page.locator('input[name=email]:visible');
	await ready.or(login).first().waitFor();
	if (await login.count()) {
		await signIn((url) => url.origin === web && !url.pathname.startsWith('/oauth/'));
		await ready.waitFor();
	}
}

async function openOdoo() {
	await page.goto(`${odoo}/odoo`);
	await signIn((url) => url.origin === odoo && url.pathname.startsWith('/odoo'));
}

/** Calls one Odoo model method as the signed-in owner. */
async function call(model, method, args = [], kwargs = {}) {
	const reply = await page.evaluate(
		async (params) => {
			const response = await fetch(`/web/dataset/call_kw/${params.model}/${params.method}`, {
				method: 'POST',
				headers: { 'content-type': 'application/json' },
				body: JSON.stringify({ jsonrpc: '2.0', method: 'call', params })
			});
			return response.json();
		},
		{ model, method, args, kwargs }
	);
	if (reply.error) throw new Error(`Odoo ${model}.${method}: ${reply.error.data?.message ?? reply.error.message}`);
	return reply.result;
}

/** Adds a product with a photo of random dots, so no two photos are the same file. */
async function addProduct(name) {
	const photo = await page.evaluate(() => {
		const canvas = document.createElement('canvas');
		canvas.width = canvas.height = 256;
		const drawing = canvas.getContext('2d');
		const dots = drawing.createImageData(256, 256);
		for (let at = 0; at < dots.data.length; at += 65_536) crypto.getRandomValues(dots.data.subarray(at, at + 65_536));
		for (let at = 3; at < dots.data.length; at += 4) dots.data[at] = 255;
		drawing.putImageData(dots, 0, 0);
		return canvas.toDataURL('image/png').split(',')[1];
	});
	const [id] = await call('product.template', 'create', [[{ name, image_1920: photo }]]);
	return id;
}

const products = async () =>
	(await call('product.template', 'search_read', [[]], { fields: ['name'], order: 'id' })).map((row) => row.name);

/** The fingerprint of the photo as Odoo serves it from its files. */
const photoOf = (id) =>
	page.evaluate(async (product) => {
		const response = await fetch(`/web/image/product.template/${product}/image_1920?unique=${Date.now()}`, { cache: 'no-store' });
		if (!response.ok) return `HTTP ${response.status}`;
		const bytes = await response.arrayBuffer();
		const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
		return `${bytes.byteLength} bytes ${[...digest].map((byte) => byte.toString(16).padStart(2, '0')).join('')}`;
	}, id);

/** Follows an operation on its own page until it ends. */
async function follow(id, limit) {
	await openControlPanel(`/operations/${id}`);
	const card = page.locator('.operation-card').first();
	let last = '';
	for (const end = Date.now() + limit; Date.now() < end; await page.waitForTimeout(500)) {
		const text = (await card.innerText().catch(() => '')).replace(/\s+/g, ' ');
		const step = text.replace(/^.*attempt \d+ of \d+ /, '').slice(0, 120);
		if (step && step !== last) log(`   ${(last = step)}`);
		if (/\bSucceeded\b/.test(text)) return;
		if (/\b(Failed|Dead letter|Cancelled)\b/i.test(text)) throw new Error(`operation ${id} failed: ${step}`);
	}
	throw new Error(`operation ${id} did not finish in time: ${last}`);
}

/** Runs `click` and returns the body of the command it sends. */
async function command(path, click) {
	const reply = page.waitForResponse((response) => response.request().method() === 'POST' && response.url().endsWith(path));
	await click();
	const response = await reply;
	const body = await response.json();
	if (!response.ok()) throw new Error(`${path} was refused: ${response.status()} ${JSON.stringify(body)}`);
	return body;
}

try {
	await openControlPanel();
	log('signed in to the control panel');
	const link = page.locator('a.workshop-card').filter({ has: page.getByText(slug, { exact: true }) });
	await page.locator('a.workshop-card').or(page.getByText('No workshops yet')).first().waitFor();
	if (!(await link.count())) {
		await page.getByLabel('Workshop name').fill('Restore Test');
		await page.getByLabel('Permanent address').fill(slug);
		const { operation_id } = await command('/v1/workshops', () => page.getByRole('button', { name: /Create and provision/ }).click());
		log(`creating the workshop ${slug}`);
		await follow(operation_id, minutes(15));
		await openControlPanel();
	}
	const workshop = (await link.first().getAttribute('href')).split('/')[2];
	const recovery = `/workshops/${workshop}/database`;

	await openOdoo();
	const id = await addProduct(kept);
	const before = { products: await products(), photo: await photoOf(id) };
	log(`signed in to Odoo and added "${kept}" (photo ${before.photo.slice(0, 24)})`);

	await openControlPanel(recovery);
	await page.getByLabel('Optional label').fill(label);
	const backup = await command('/database/backups', () => page.getByRole('button', { name: 'Create backup' }).click());
	log('backup started');
	await follow(backup.operation_id, minutes(10));

	await openOdoo();
	await call('product.template', 'unlink', [[id]]);
	await addProduct(added);
	const changed = await products();
	if (changed.includes(kept) || !changed.includes(added)) throw new Error('Odoo did not take the changes');
	log(`deleted "${kept}" and added "${added}"`);

	await openControlPanel(recovery);
	const row = page.locator('article.recovery-row').filter({ hasText: label });
	const confirmation = row.locator('.restore input');
	const again = row.getByRole('button', { name: /Authenticate again/ });
	await confirmation.or(again).first().waitFor();
	if (await again.count()) {
		await again.click();
		await page.locator('input[name=email]:visible, input[type=password]:visible').first().waitFor();
		await signIn((url) => url.origin === web && url.pathname === recovery);
		await confirmation.waitFor();
		log('confirmed the sign-in again');
	}
	await confirmation.fill(slug);
	const restore = await command('/database/restores', () => row.getByRole('button', { name: 'Restore complete workshop' }).click());
	log('restore started');
	await follow(restore.operation_id, minutes(20));

	await openOdoo();
	const after = { products: await products(), photo: await photoOf(id) };
	log(`signed in to Odoo again; photo ${after.photo.slice(0, 24)}`);
	if (JSON.stringify(after) !== JSON.stringify(before))
		throw new Error(`the workshop differs from the backup: ${JSON.stringify({ before, after })}`);
	log(`PASSED: "${kept}" and its photo are back, "${added}" is gone`);
} catch (error) {
	log(`FAILED: ${error.message.split('\n')[0]}`);
	if (process.env.SCREENSHOT) await page.screenshot({ path: process.env.SCREENSHOT }).catch(() => {});
	process.exitCode = 1;
} finally {
	await browser.close();
}
