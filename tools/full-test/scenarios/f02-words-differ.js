// F-02: two admins connect their servers, and one answers that the six words don't match. Nothing may be left on either server.
// Dora is the admin of server A, Fred of server B; the two servers are not paired.
const d = await ensure('dora', '/admin/federation/pair'), f = await ensure('fred', '/admin/federation/pair'); const dm = d.locator('main'), fm = f.locator('main');
const peers = async (p) => (await p.locator('main').getByRole('region', { name: /Servers in this federation/ }).locator('tbody tr').count()) - 1;
const words = async (p) => (await p.locator('main .words').innerText()).trim();
await step('F-02 both consoles show the same six words', async () => {
  await click(f, 'Make a code'); await proof(f, 'fred'); await fm.locator('.adm-code').waitFor(); const c = (await fm.locator('.adm-code').innerText()).trim();
  await fill(d, 'Its address', B); await fill(d, 'Its one-time code', c); await click(d, 'Connect'); await proof(d, 'dora');
  await until('A shows words', async () => /-/.test(await words(d))); await until('B shows words by itself', async () => /-/.test(await words(f))); if (await words(d) !== await words(f)) throw new Error(await words(d) + ' // ' + await words(f)); return words(d);
});
await step('F-02 Dora says they do not match', async () => { await click(d, 'Cancel'); await proof(d, 'dora'); await at(d, /\/admin\/federation$/); await sleep(800); if (await peers(d)) throw new Error('A lists the other server'); });
await step('F-02 B hears of it, and cannot go on', async () => {
  await until('B leaves the comparison', async () => !(await fm.locator('.words').count()), 15000); const t = await text(f, 600); await go(f, '/admin/federation', 1200); if (await peers(f)) throw new Error('B lists the other server'); return t;
});
