// Signs in on Rauthy's page, for both browser tests.

/**
 * Call once, before the first page is opened. Rauthy's form works through a
 * script. Until that has loaded, Enter makes the browser send the form itself,
 * which Rauthy answers with a bare "Content type error". This stops that, so an
 * early Enter does nothing and signIn repeats it.
 */
export const prepareSignIn = (page) =>
	page.addInitScript(() => {
		if (location.pathname.startsWith('/auth/v1/')) addEventListener('submit', (event) => event.preventDefault());
	});

/**
 * Answers the sign-in server until the browser is where `arrived(url)` says.
 * Types the password on the origin `auth` and nowhere else.
 */
export async function signIn(page, { auth, email, password, arrived }) {
	const mail = page.locator('input[name=email]:visible');
	const secret = page.locator('input[type=password]:visible');
	for (const end = Date.now() + 60_000; Date.now() < end; await page.waitForTimeout(500)) {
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
