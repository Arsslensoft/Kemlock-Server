// X-17: a login typed on a site and saved from the page by E is on W, with the site's address.
const user = 'kai.site' + Date.now() % 1e5, page = '<!doctype html><title>Door</title><form action="/done"><label>User name <input name="username" autocomplete="username"></label><label>Password <input name="password" type="password" autocomplete="current-password"></label><button>Sign in</button></form>';
await X.ctx.route('https://harbour.example.com/**', (q) => q.fulfill({ contentType: 'text/html', body: q.request().url().includes('/done') ? '<!doctype html><h1>Welcome</h1>' : page }));
const k = await ensure('kai', '/vault'), s = await X.ctx.newPage(); await s.goto('https://harbour.example.com/login'); await sleep(1000);
await step('X-17 E offers to save, and W has it', async () => {
  // Typed by hand: the extension offers to save what a person typed, not what a script set
  await s.getByLabel('User name').click(); await s.keyboard.type(user); await s.getByLabel('Password').click(); await s.keyboard.type('Site-pass 1!'); await s.keyboard.press('Escape'); await click(s, 'Sign in');
  let f; await until('the card', async () => (f = s.frames().find((x) => /#save/.test(x.url()))), 8000); await sleep(1500); const t = Date.now(); await f.getByRole('button', { name: 'Save', exact: true }).click();
  let l; await until('in E', async () => (l = (await X.call('logins')).find((x) => x.username === user))); await go(k, '/vault/' + l.id, 1200); await until('on W', async () => (await k.locator('main').getByText('harbour.example.com').count()) > 0); return Date.now() - t + ' ms';
});
await s.close();
