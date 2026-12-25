// S-10: collections and groups of a space. What one admin changes, the other member's open page shows by itself.
const r = await ensure('robin', '/spaces'), k = await ensure('kai', '/spaces'); const rm = r.locator('main'), km = k.locator('main'), dlg = r.getByRole('dialog');
const path = process.env.SPACE ?? st.sharedSpace; if (!path) throw new Error('Set SPACE to the path of a space that Robin and Kai share');
await trust(k, path, r); await go(r, path, 1500);
const tag = Date.now() % 1e5, first = 'Spare ' + tag, last = 'Shed ' + tag, group = 'Porters ' + tag;
const there = (p, name) => async () => (await p.innerText()).includes(name);
await step('S-10 a new collection, renamed and deleted; the member, who may not open it, never sees it', async () => {
  await rm.getByRole('textbox', { name: 'New collection' }).fill(first); await click(r, 'Add the collection'); await until('Robin sees it', there(rm, first));
  await rm.getByRole('button', { name: 'Rename ' + first }).click(); const n = rm.getByRole('textbox', { name: 'New name for ' + first }); await n.fill(last); await n.press('Enter'); await until('it has its new name', there(rm, last));
  await sleep(2000); if (/Spare|Shed/.test(await km.innerText())) throw new Error('Kai sees a collection they may not open');
  await rm.getByRole('button', { name: 'Delete ' + last }).click(); await sleep(600); await dlg.getByRole('button').last().click(); await until('it is gone', async () => !(await there(rm, last)()));
});
await step('S-10 a collection the member opens is renamed on their page too', async () => {
  const shared = (await km.innerText()).match(/Kai Berg → (.+)/)[1].trim(), other = 'Door codes ' + tag;
  for (const [from, to] of [[shared, other], [other, shared]]) { await rm.getByRole('button', { name: 'Rename ' + from, exact: true }).click(); const n = rm.getByRole('textbox', { name: 'New name for ' + from }); await n.fill(to); await n.press('Enter'); await until(`Kai sees ${to}`, there(km, '→ ' + to)); }
});
await step('S-10 a new group, and its deletion', async () => {
  await rm.getByRole('textbox', { name: 'New group' }).fill(group); await rm.locator('label', { hasText: 'Kai Berg' }).last().click(); await click(r, 'Add the group'); await until('Kai sees it', there(km, group));
  await rm.getByRole('button', { name: 'Delete ' + group }).click(); await sleep(600); await dlg.getByRole('button').last().click(); await until('it is gone', async () => !(await there(rm, group)()));
});
await step('S-10 the report opens and leads back', async () => { await click(r, 'Space report'); await at(r, /\/report$/); await shot(r, 's10-report', true); });
