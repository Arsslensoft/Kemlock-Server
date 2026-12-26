// X-03, X-04: an edit and a delete made on one device show on the others, timed. Makes its own login and note, with new names on each run.
const k = await ensure('kai', '/vault'), N = 'Edit' + Date.now().toString(36).slice(-5); let id, note;
await go(k, '/vault?q=' + N, 700);
await step('X-03 a login and a note made in the extension are on the web', async () => {
  await X.call('saveLogin', { id: null, input: { name: N + ' Login', username: 'kai.first', password: 'E-pass-1', websites: ['https://extension.example.com'] } });
  await X.call('saveNote', { id: null, input: { title: N + ' Note', text: 'to be deleted' } });
  id = (await X.call('logins')).find((i) => i.name === N + ' Login').id; note = (await X.call('notes')).find((i) => (i.title ?? i.name) === N + ' Note').id;
  await until('both on the web', async () => /Login/.test(await text(k, 3000)) && (await text(k, 3000)).includes(N + ' Note'));
});
await step('X-03 an edit in the extension shows on the web', async () => {
  await X.call('saveLogin', { id, input: { name: N + ' Login', username: 'kai.edited', password: 'E-pass-2', websites: ['https://extension.example.com'] } });
  await until('the new username on the web', async () => (await text(k, 3000)).includes('kai.edited'));
});
await step('X-03 an edit on the web shows in the extension', async () => {
  await go(k, '/vault/' + id + '/edit', 900); await fill(k, 'Username', 'kai.web'); await click(k, 'Save');
  await until('the new username in the extension', async () => (await X.call('logins')).find((i) => i.id === id)?.username === 'kai.web');
});
await step('X-04 a delete in the extension leaves the web list', async () => {
  await go(k, '/vault?q=' + N, 700); await X.call('deleteNote', { id: note });
  await until('gone from the web', async () => !(await text(k, 3000)).includes(N + ' Note'));
});
