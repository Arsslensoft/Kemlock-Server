// F-02: two admins connect their servers, and one answers that the six words don't match. That server trusts nothing, whatever the other does.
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
// Nothing A could send would be proof: whoever sits between the two would hold it back. So each admin compares alone, and B is told by A's refusal.
await step('F-02 if Fred goes on all the same, B says that A refuses it', async () => {
  for (const l of await f.locator('main label:has(input[type=checkbox])').filter({ hasText: /^(The six words match|You can't make|Copying a vault|\S+ sees the metadata)/ }).all()) if (!(await l.locator('input').isChecked())) await l.click(); await click(f, /^Pair with/); await proof(f, 'fred', 800); await f.getByText(/^Paired with/).waitFor(); await go(f, '/admin/federation', 800);
  const may = f.getByRole('button', { name: /^Allow this server/ }); if (await may.waitFor({ timeout: 20000 }).then(() => true, () => false)) { await may.click(); await proof(f, 'fred', 800); }
  const row = fm.getByRole('region', { name: /Servers in this federation/ }).getByRole('row', { name: new RegExp(A + '(?!.*this server)') }).last(); const ms = await until('B says so', async () => /Refuses this server/.test(await row.innerText()), 90000); await go(d, '/admin/federation', 800); if (await peers(d)) throw new Error('A lists the other server'); return ms + ' ms';
});
await step('F-02 he unpairs it, and neither lists the other', async () => {
  await click(f, /^Unpair /); const g = f.getByRole('dialog').or(f.getByRole('alertdialog')); say('   asks:', (await g.innerText()).replace(/\n+/g, ' | ')); await g.getByRole('button', { name: 'Unpair' }).click(); await proof(f, 'fred'); const more = f.getByRole('button', { name: 'Unpair anyway' }); if (await more.waitFor({ timeout: 15000 }).then(() => true, () => false)) { await more.click(); await proof(f, 'fred'); } await until('B lists only itself', async () => !(await peers(f)), 40000);
});
