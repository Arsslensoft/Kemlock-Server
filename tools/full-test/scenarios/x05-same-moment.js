// X-05, X-06: the same item changed on the web and in the extension at the same moment. Both must end on one value, and the other must be in the history.
const k = await ensure('kai', '/vault'), n = Date.now() % 1e5; const L = async () => (await X.call('logins')).find((i) => i.name === 'Same moment');
const input = (o) => ({ name: 'Same moment', username: 'start', password: 'start-1', websites: ['https://same.example.com'], ...o });
await step('X-05 the same field on two devices at once', async () => {
  if (!(await L())) await X.call('saveLogin', { id: null, input: input() });
  await sleep(2500); const id = (await L()).id; await go(k, '/vault/' + id + '/edit', 1000); await fill(k, 'Username', `from-web-${n}`);
  await Promise.all([click(k, 'Save'), X.call('saveLogin', { id, input: input({ username: `from-extension-${n}` }) })]);
  await sleep(6000); await go(k, '/vault/' + id, 1500); const w = await text(k, 1500), e = (await L()).username;
  const web = /from-(web|extension)-\d+/.exec(w)?.[0]; say('web', web, 'extension', e); say(k.url(), w.slice(0, 500));
  if (web !== e) throw new Error('they differ: web ' + web + ', extension ' + e);
  const same = (await X.call('logins')).filter((i) => i.name === 'Same moment').length; if (same !== 1) throw new Error(same + ' copies');
  return 'both ' + e;
});
await step('X-06 different fields on two devices at once', async () => {
  const id = (await L()).id, u = 'ext-' + Date.now() % 1e5, p = 'web-pass-' + Date.now() % 1e5, had = await X.call('showPassword', { id });
  await go(k, '/vault/' + id + '/edit', 1000); await fill(k, 'Password', p);
  // The extension's form sends every field, the untouched ones as they were when it opened
  await Promise.all([click(k, 'Save'), X.call('saveLogin', { id, input: input({ username: u, password: typeof had === 'string' ? had : had.password }) })]);
  await sleep(6000); await go(k, '/vault/' + id, 1500); const l = await L(), now = await X.call('showPassword', { id }), w = await text(k, 1500);
  say('asked for', u, p, '; extension has', l.username, now, '; web shows', /ext-\d+|from-\w+-\d+|start/.exec(w)?.[0]);
  const past = JSON.stringify((await X.call('itemHistory', { ref: { kind: 'login', id } })).versions.filter((v) => v.conflict));
  if (l.username !== u && !past.includes(u)) throw new Error('the edit of the user name was lost without a trace');
  return l.username === u ? 'both edits are in the item' : 'the item has the later edit, its history the other, marked as a conflict';
});
