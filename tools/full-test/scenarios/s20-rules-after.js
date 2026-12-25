// S-20, second half: run it a minute and a half after s20-rules.js, with Kai's page left alone.
const SPACE = '/spaces/eb9990cc-d040-46e5-ba0b-1a1dbb1cef60', card = (p) => p.locator('section[aria-labelledby=h-rules]'), button = (p) => card(p).getByRole('button', { name: 'Save rules' });
const rule = async (p, n, on) => { const s = card(p).getByRole('switch', { name: n }); if ((await s.isChecked()) !== on) await card(p).locator('label.switch', { hasText: n }).first().click(); };
const saveRules = async (p) => { await button(p).click(); await proof(p, 'robin'); await sleep(2500); if (!(await button(p).isDisabled())) throw new Error('not saved: ' + (await card(p).innerText()).slice(-300)); };
// The timeout binds the owner too: Robin has to be signed in again before the second step.
const r = await ensure('robin', SPACE), k = P.kai;
await step('the page Kai left alone has locked', async () => { const u = new URL(k.url()).pathname; if (!/unlock/.test(u)) throw new Error(u); });
await step('the timeout off, no Sends on', async () => { await go(r, SPACE, 3000); await card(r).getByLabel('Session timeout').selectOption('0'); await rule(r, 'No Sends', true); return saveRules(r); });
const kk = await ensure('kai', '/send');
await step('making a Send is refused with the reason', async () => { await go(kk, '/send', 2500); const m = kk.locator('main'); await m.getByLabel('Name', { exact: true }).fill('Not allowed'); await m.getByLabel('Text', { exact: true }).last().fill('nothing'); await m.getByRole('button', { name: /create|make/i }).last().click(); await sleep(2500); await kk.screenshot({ path: W + '/shots/s20-refused.png', fullPage: true }); const t = await m.innerText(); if (!/A rule of one of your spaces/.test(t)) throw new Error(t.slice(0, 200)); return 'refused with the reason'; });
await step('two-step sign-in is asked of who joins', async () => { await go(r, SPACE, 2500); await rule(r, 'No Sends', false); await rule(r, 'Require two-step login', true); return saveRules(r); });
