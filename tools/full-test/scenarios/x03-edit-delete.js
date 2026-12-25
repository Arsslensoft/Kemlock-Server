// X-03, X-04: an edit and a delete made on one device show on the others, timed.
const k = P.kai, until = async (f, ms = 8000) => { const t = Date.now(); while (Date.now() - t < ms) { if (await f().catch(() => false)) return Date.now() - t; await sleep(60); } throw new Error('not within ' + ms + ' ms'); };
const logins = async () => (await X.call('logins'));
let id;
await step('X-03 an edit in the extension shows on the web', async () => {
  const l = (await logins()).find((i) => i.name === 'Zext Login'); id = l.id;
  await go(k, '/vault?q=Zext', 700);
  await X.call('saveLogin', { id, input: { name: 'Zext Login', username: 'kai.edited', password: 'E-pass-2', websites: ['https://extension.example.com'] } });
  return (await until(async () => (await text(k, 3000)).includes('kai.edited'))) + ' ms';
});
await step('X-03 an edit on the web shows in the extension', async () => {
  await go(k, '/vault/' + id + '/edit', 900); await fill(k, 'Username', 'kai.web'); await click(k, 'Save'); 
  return (await until(async () => (await logins()).find((i) => i.id === id)?.username === 'kai.web')) + ' ms';
});
await step('X-04 a delete in the extension leaves the web list', async () => {
  const n = (await X.call('notes')).find((i) => i.title === 'Zext Note' || i.name === 'Zext Note'); await go(k, '/vault?q=Zext', 700);
  await X.call('deleteNote', { id: n.id });
  return (await until(async () => !(await text(k, 3000)).includes('Zext Note'))) + ' ms';
});
