// X-07: P edits without a network while W edits the same item; then P is back. The newer edit wins and there is one item.
// Run phone/x07-offline.sh beside it: it takes the network away, edits on P, and gives it back when this script says so.
const k = await ensure('kai', '/vault'), m = k.locator('main'), name = 'Offline', L = async () => (await X.call('logins')).filter((l) => l.name === name);
if (!(await L()).length) await X.call('saveLogin', { id: null, input: { name, username: 'before', password: 'Off-pass-1', websites: [] } });
const id = (await L())[0].id;
await step('X-07 W edits while P is away', async () => { await go(k, `/vault/${id}/edit`, 1200); await fill(k, 'Username', 'from-web'); await click(k, 'Save'); await until('on E', async () => (await L())[0].username === 'from-web'); });
say('NOW edit "Offline" on P: user name "from-phone", then give it its network back');
await step('X-07 the later edit, made on P, is on W and E', async () => {
  const t = await until('on E', async () => (await L())[0].username === 'from-phone', 90000); await until('on W', async () => (await m.innerText()).includes('from-phone'), 5000);
  if ((await L()).length !== 1) throw new Error((await L()).length + ' copies'); return t + ' ms';
});
