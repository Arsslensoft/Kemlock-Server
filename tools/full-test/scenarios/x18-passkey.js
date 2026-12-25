// X-18: a passkey made on a site with E signs in there again, and W lists it. The page is the extension's own test page, which checks both answers.
const html = readFileSync(process.env.PASSKEY_PAGE ?? `${W}/files/passkey.html`, 'utf8'), k = await ensure('kai', '/vault?kind=passkey');
await X.ctx.route('https://orbit.example.net/**', (q) => q.fulfill({ contentType: 'text/html', body: html })); const s = await X.ctx.newPage(); await s.goto('https://orbit.example.net/passkey'); await sleep(1200);
const card = async (re) => { for (let i = 0; i < 60; i++) { for (const f of s.frames().slice(1)) if (re.test(await f.locator('body').innerText().catch(() => ''))) return f; await sleep(150); } throw new Error('no card ' + re); };
for (const old of await X.call('passkeys')) if (/orbit/i.test(JSON.stringify(old))) await X.call('deletePasskey', { id: old.id });
await step('X-18 make it, and W lists it', async () => { await click(s, 'Create passkey'); const f = await card(/Save a passkey in Klavidor/); await sleep(700); await f.getByRole('button', { name: /^Save a passkey$/ }).click(); return (await until('on W', async () => /orbit\.example\.net/.test(await k.locator('main').innerText()))) + ' ms'; });
await step('X-18 sign in with it', async () => { await click(s, 'Sign in with passkey'); const f = await card(/Sign in with a passkey/); await sleep(700); await f.getByRole('button', { name: /Sam/ }).first().click(); await until('the site accepts it', async () => /signed in|verified/i.test(await s.locator('body').innerText())); });
await s.close();
