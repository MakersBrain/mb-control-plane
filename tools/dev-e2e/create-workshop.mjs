// Logs in to the `make dev` stack and creates a workshop through the real UI,
// failing unless it reaches the trial state.
//
//   npm --prefix tools/dev-e2e ci
//   CHROME=$(which chromium) node tools/dev-e2e/create-workshop.mjs [slug]
//
// CONTROL_WEB_URL and CHROME override the defaults. Without CHROME the browser
// installed by `npx playwright-core install chromium` is used.
import { readFileSync } from 'node:fs';
import { chromium } from 'playwright-core';

const root = new URL('../../', import.meta.url);
const envFile = readFileSync(new URL('deploy/.env', root), 'utf8');
const setting = (name, fallback) =>
	envFile.match(new RegExp(`^${name}=(.*)$`, 'm'))?.[1] || fallback;
const base = process.env.CONTROL_WEB_URL ?? `http://localhost:${setting('CONTROL_WEB_PORT', '4175')}`;
const email = setting('CONTROL_OPERATOR_EMAILS', 'owner@example.test').split(',')[0].trim();
const password = readFileSync(
	new URL('deploy/secrets/runtime/rauthy_bootstrap_admin_password', root),
	'utf8'
).trim();
const slug = process.argv[2] ?? `dev-${Date.now().toString(36)}`;

const browser = await chromium.launch({
	headless: true,
	...(process.env.CHROME ? { executablePath: process.env.CHROME } : {})
});
try {
	const page = await browser.newPage();
	page.setDefaultTimeout(60_000);
	await page.goto(base);
	await page.locator('input[type=email], input[name=email]').fill(email);
	await page.keyboard.press('Enter');
	await page.locator('input[type=password]').fill(password);
	await page.keyboard.press('Enter');
	await page.waitForURL(`${base}/`);

	await page.getByLabel('Workshop name').fill(`Dev ${slug}`);
	await page.getByLabel('Permanent address').fill(slug);
	await page.getByRole('button', { name: /Create and provision/ }).click();

	await page.getByText('Succeeded').first().waitFor();
	await page.getByText(slug, { exact: true }).waitFor();
	await page.getByText('trial', { exact: true }).first().waitFor();
	console.log(`workshop ${slug} provisioned and in trial`);
} catch (error) {
	console.error(`workshop creation failed: ${error.message.split('\n')[0]}`);
	process.exitCode = 1;
} finally {
	await browser.close();
}
