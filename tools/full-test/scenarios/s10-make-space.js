// Before S-10, S-11 and S-20: Robin makes a new space and shares it with Kai, and its address is kept for the scripts that need one.
// Without it they would work on a space that an earlier run left in some state.
const name = 'House ' + new Date().toISOString().slice(11, 19).replace(/:/g, ''), item = 'Key for ' + name;
const compare = async (p, digits) => { const last = p.getByRole('textbox', { name: /last group/i }); if (await last.isVisible({ timeout: 3000 }).catch(() => false)) await last.fill(digits.at(-1)); };
const r = await ensure('robin', '/spaces'), k = await ensure('kai', '/spaces'); const rm = r.locator('main'), km = k.locator('main');
await X.open(); if (!(await X.call('popup')).state.unlocked) await X.call('unlock', { password: st.people.kai.extensionPassword });
const kaiFp = await numbers(k), robinFp = await numbers(r); let space, itemPath;
await step('before S-10: Robin makes a space and invites Kai', async () => {
  await go(r, '/spaces', 1000); await rm.getByRole('textbox', { name: 'Space name' }).fill(name); await rm.getByRole('textbox', { name: 'First collection' }).fill('Keys'); await click(r, 'Make the space');
  await until('the space is there', async () => /\/spaces\/[0-9a-f-]{36}/.test(r.url()) || (await rm.innerText()).includes(name));
  if (!/\/spaces\/[0-9a-f-]{36}/.test(r.url())) await rm.getByRole('button', { name: 'Open ' + name }).click(); await sleep(1500); space = new URL(r.url()).pathname;
  await click(r, 'Invite people'); await rm.getByRole('textbox', { name: 'Email' }).fill('kai@example.co'); await rm.locator('label', { hasText: 'Keys' }).first().click(); await click(r, 'Send the invitation');
  await until('Kai is listed as invited', async () => /kai@example.co|Kai Berg/.test(await rm.innerText()));
});
await step('before S-10: Kai compares and accepts on the web', async () => {
  await go(k, space, 2500); await compare(k, robinFp); const b = km.getByRole('button', { name: /^(It matches|Accept the invitation)$/ });
  for (let i = 0; i < 2 && await b.first().isVisible().catch(() => false); i++) { await b.first().click(); await sleep(1500); }
});
await step('before S-10: Robin compares and confirms Kai', async () => {
  await go(r, space, 1500); await rm.getByRole('button', { name: 'Confirm Kai Berg' }).click(); await sleep(1200); await compare(r, kaiFp); await rm.getByRole('button', { name: 'It matches' }).click();
  await until('Kai can read the name of the space', async () => (await km.innerText()).includes(name));
});
await step('before S-10: a login in it, for the scripts that look at one', async () => {
  await go(r, '/vault/new?kind=login', 1500); await rm.getByRole('textbox', { name: 'Name', exact: true }).fill(item); await rm.getByRole('textbox', { name: 'Password', exact: true }).fill('north door 1');
  await rm.getByLabel('Save to').selectOption({ label: name + ': Keys' }); await click(r, 'Save'); await at(r, /^\/vault\/[0-9a-f-]{36}$/); st.sharedItem = new URL(r.url()).pathname; st.sharedSpace = space; save(); return space;
});
