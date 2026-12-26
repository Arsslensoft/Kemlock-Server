// I-03 on the extension: someone new, who has no master password, signs up through the provider on the web, then signs in through the provider in a second, empty profile of the extension;
// her web page approves it; both show the same twelve groups; the popup then opens her vault. PROVIDER_BLANK=1 leaves the address to the server.
const fs = await import('node:fs'); await globalThis.Y?.close().catch(() => {});
const dir = W + '/tmp/ext2', profile = W + '/tmp/ext2-profile'; for (const d of [dir, profile]) fs.rmSync(d, { recursive: true, force: true });
fs.cpSync(W + '/tmp/ext', dir, { recursive: true });
globalThis.Y = await browser.browserType().launchPersistentContext(profile, { headless: true, channel: 'chromium', viewport: { width: 1280, height: 900 }, ignoreHTTPSErrors: true, ignoreDefaultArgs: ['--disable-extensions'], args: ['--disable-extensions-except=' + dir, '--load-extension=' + dir, '--ignore-certificate-errors', '--no-first-run'] });
const worker = Y.serviceWorkers()[0] ?? (await Y.waitForEvent('serviceworker', { timeout: 20000 })); const id = new URL(worker.url()).host; await sleep(1200);
const e = await Y.newPage(); e.setDefaultTimeout(9000); const b = (n) => e.getByRole('button', { name: n }).first(); const own = 'second browser password';
let who, w;
await step('I-03 someone new signs up through the provider', async () => {
  w = await person('fresh', { fresh: true }); await w.goto(A); await fill(w, 'Email', 'someone@example.co'); await click(w, 'Continue'); await w.getByRole('button', { name: /^Sign in with Example/ }).click();
  const a = w.locator('#fresh'); await a.waitFor(); who = new URL(await a.getAttribute('href'), w.url()).searchParams.get('as'); await a.click(); await at(w, /^\/vault$/, 30000); await shot(w, 'i03-web'); return who;
});
await step('I-03 the extension opens the provider and comes back', async () => {
  await e.goto(`chrome-extension://${id}/src/setup/index.html`); await e.getByLabel('Browser password', { exact: true }).first().fill(own); await e.getByLabel('Type it again', { exact: true }).first().fill(own); await b('Create the vault').click();
  await e.getByRole('radio', { name: /Klavidor Server/ }).or(e.getByRole('button', { name: /Klavidor Server/ })).first().click(); await e.getByLabel('Server address').fill(A); await b('Continue').click(); await b(/^Allow access to/).click();
  const opened = Y.waitForEvent('page', { timeout: 12000 }); await b('Sign in with SSO').click(); const provider = await opened; await provider.click('#' + who);
  await until('it asks for an approval', async () => /approv/i.test(await e.locator('body').innerText()), 15000);
});
let shown;
await step('I-03 her web page approves the extension', async () => {
  const p = w; await go(p, '/devices', 2500); shown = [...(await p.locator('main').innerText()).matchAll(/Group \d+:\s*(\d{5})/g)].map((x) => x[1]);
  await p.getByRole('button', { name: /^Approve / }).first().click(); await until('it is among her devices', async () => /Klavidor for browsers/.test(await p.locator('main').innerText()));
});
await step('I-03 the numbers match and the vault opens', async () => {
  await until('it asks for the numbers', async () => e.getByRole('button', { name: 'They match', exact: true }).isVisible(), 15000); if (shown?.length !== 12) throw new Error('the web page showed no numbers to compare');
  for (const field of await e.locator('input').all()) { const n = Number(((await field.evaluate((x) => x.labels?.[0]?.textContent ?? '')).match(/\d+/) ?? [])[0]); if (n) await field.fill(shown[n - 1]); }
  await b('They match').click(); await sleep(3500); const pop = await Y.newPage(); await pop.setViewportSize({ width: 400, height: 600 }); await pop.goto(`chrome-extension://${id}/src/popup/index.html`); await sleep(1500);
  const t = await text(pop, 600, 'body'); if (!/New login/.test(t)) throw new Error(t); return t.slice(0, 200);
});
await Y.close();
