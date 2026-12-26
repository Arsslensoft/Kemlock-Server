// X-04: the trash follows on every device: deleted on E, restored on W, deleted again, gone for good, and emptied at once.
const name = 'Trash ' + Date.now() % 1e5, k = await ensure('kai', '/vault');
const listed = async () => (await X.call('logins')).find((l) => l.name === name), main = async () => k.locator('main').innerText();
await X.call('saveLogin', { id: null, input: { name, username: 'kai.trash', password: 'Trash-pass-1', websites: [] } });
const id = (await listed()).id;
await step('X-04 deleted on E, it is in the trash of W', async () => { await go(k, '/trash', 1500); await X.call('deleteLogin', { id }); return (await until('in the web trash', async () => (await main()).includes(name))) + ' ms'; });
await step('X-04 restored on W, it is back on E', async () => {
  await k.locator('main').getByRole('button', { name: 'Restore ' + name, exact: true }).click();
  return (await until('back on E', async () => !!(await listed()))) + ' ms';
});
await step('X-04 deleted for good on E, it leaves the trash of W', async () => {
  await X.call('deleteLogin', { id }); await until('in the web trash again', async () => (await main()).includes(name));
  await X.call('deleteFromTrash', { ids: [id], id }); return (await until('gone', async () => !(await main()).includes(name))) + ' ms';
});
await step('X-04 the trash emptied on E, W is empty too and E goes on syncing', async () => {
  for (let i = 0; i < 6; i++) { await X.call('saveLogin', { id: null, input: { name: `${name} ${i}`, username: 'u', password: 'Trash-pass-1', websites: [] } }); await X.call('deleteLogin', { id: (await X.call('logins')).find((l) => l.name === `${name} ${i}`).id }); }
  await until('six in the web trash', async () => ((await main()).match(new RegExp(name + ' \\d', 'g')) ?? []).length >= 6);
  await X.call('emptyTrash'); await until('the web trash is empty', async () => !(await main()).includes(name));
  // It once stopped here with "This sync would remove 201 of 201 items"
  await X.call('syncNow'); await sleep(2500); const s = JSON.stringify(await X.call('syncStatus')); if (/removals/i.test(s)) throw new Error('E stopped: ' + s.slice(0, 200));
});
