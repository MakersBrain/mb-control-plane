// Logs in to the `make dev` stack and creates a workshop through the real UI,
// failing unless the real driver provisions it and it reaches the trial state.
//
//   npm --prefix tools/dev-e2e ci
//   CHROME=$(which chromium) node tools/dev-e2e/create-workshop.mjs [slug]
//
// ENV_FILE selects the stack's environment file (default deploy/.env); its
// secrets are read from secrets/runtime beside it. CONTROL_WEB_URL and CHROME
// override the defaults. Without CHROME the browser installed by
// `npx playwright-core install chromium` is used.
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { chromium } from 'playwright-core';
import { prepareSignIn, signIn } from './sign-in.mjs';

const root = new URL('../../', import.meta.url);
const envUrl = process.env.ENV_FILE
	? pathToFileURL(process.env.ENV_FILE)
	: new URL('deploy/.env', root);
const envFile = readFileSync(envUrl, 'utf8');
const setting = (name, fallback) =>
	envFile.match(new RegExp(`^${name}=(.*)$`, 'm'))?.[1] || fallback;
const base = process.env.CONTROL_WEB_URL ?? `http://localhost:${setting('CONTROL_WEB_PORT', '4175')}`;
const email = setting('CONTROL_OPERATOR_EMAILS', 'owner@example.test').split(',')[0].trim();
const password = readFileSync(
	new URL('secrets/runtime/rauthy_bootstrap_admin_password', envUrl),
	'utf8'
).trim();
// Initialising a fresh Odoo database takes minutes, not seconds.
const provisioning = { timeout: 15 * 60_000 };
const slug = process.argv[2] ?? `dev-${Date.now().toString(36)}`;

const browser = await chromium.launch({
	headless: true,
	...(process.env.CHROME ? { executablePath: process.env.CHROME } : {})
});
try {
	const page = await browser.newPage();
	page.setDefaultTimeout(60_000);
	await prepareSignIn(page);
	// On an empty database Rauthy first makes its signing keys, which takes a random
	// few seconds. Until then the panel leads to a page that cannot load, so open it again.
	const form = page.locator('input[name=email]:visible');
	for (const end = Date.now() + 90_000; !(await form.count()); ) {
		if (Date.now() > end) throw new Error(`no sign-in form at ${page.url().split('?')[0]}`);
		await page.goto(base).catch(() => {});
		await form.waitFor({ timeout: 5_000 }).catch(() => {});
	}
	const auth = new URL(page.url()).origin;
	await signIn(page, { auth, email, password, arrived: (url) => url.href === `${base}/` });

	await page.getByLabel('Workshop name').fill(`Dev ${slug}`);
	await page.getByLabel('Permanent address').fill(slug);
	await page.getByRole('button', { name: /Create and provision/ }).click();

	await page.getByText('Succeeded').first().waitFor(provisioning);
	await page.getByText(slug, { exact: true }).waitFor();
	await page.getByText('trial', { exact: true }).first().waitFor(provisioning);
	console.log(`workshop ${slug} provisioned and in trial`);
} catch (error) {
	console.error(`workshop creation failed: ${error.message.split('\n')[0]}`);
	process.exitCode = 1;
} finally {
	await browser.close();
}
