// X-08, X-10: an item with a favourite and an own field, saved on W while E is locked, is there right after E is unlocked.
const k = await ensure('kai', '/vault/new?kind=login'), m = k.locator('main'), name = 'Locked ' + Date.now() % 1e5;
await X.call('lock'); await go(k, '/vault/new?kind=login', 900);
await m.getByRole('textbox', { name: 'Name', exact: true }).fill(name); await fill(k, 'Username', 'kai.locked'); await m.getByLabel('Password', { exact: true }).first().fill('Locked-pass-1');
await click(k, 'Add a field'); await k.getByText('Your own field').click(); await m.getByLabel('Field 1 name').fill('Locker'); await m.getByLabel('Field 1 value').fill('Bay 42'); await m.getByText('Add to favorites').click();
await click(k, 'Save'); await k.waitForURL(/vault\/[0-9a-f-]{36}$/); const id = k.url().split('/').pop();
await step('X-08 there after the unlock, X-10 with its favourite and its field', async () => {
  await sleep(1500); const t = Date.now(); await X.call('unlock', { password: st.people.kai.extensionPassword }); let l;
  await until('on E', async () => (l = (await X.call('logins')).find((x) => x.id === id)), 15000); const all = JSON.stringify(l);
  if (!l.pinned) throw new Error('not a favourite: ' + all.slice(0, 300)); if (!all.includes('Bay 42')) throw new Error('no own field: ' + all.slice(0, 300)); return Date.now() - t + ' ms';
});
