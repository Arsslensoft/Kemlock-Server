// F-03, F-05: a new person's vault on server A is copied to server B once Fred, its admin, accepts; a change follows within seconds; the
// page "Where your vault is stored" says so; and when Dora stops the copying, B no longer holds it. The servers are paired (f01-pair.js)
// and A lets anyone make an account. B's database is only read.
const { execFileSync } = await import('node:child_process'); const db = (base, q) => execFileSync('sqlite3', ['-readonly', `${W}/srv/data-${String.fromCharCode(97 + Number(new URL(base).port) - 9443)}/db.sqlite3`, q], { encoding: 'utf8' }).trim();
const tag = Date.now() % 1e6, who = 'copied', email = `cleo.${tag}@example.co`, password = 'a long pass phrase for cleo ' + tag; st.people[who] = { email, name: 'Cleo Ferro', password, base: A }; save();
const c = await person(who, { fresh: true }), d = await ensure('dora', '/admin'), f = await ensure('fred', '/admin'); const cm = c.locator('main'), dm = d.locator('main'), fm = f.locator('main'); let uid;
const held = () => db(B, `select count(*) || '/' || coalesce(max(revision), 0) from items where kind = 'login' and hex(owner_id) = '${uid}'`), account = () => db(B, `select count(*) from users where email = '${email}'`);
const field = (n) => cm.getByRole('textbox', { name: n, exact: true });
await step('F-03 a new account on A with one login', async () => {
  await c.goto(A + '/sign-up'); await fill(c, 'Email', email); await fill(c, 'Name (optional)', 'Cleo Ferro'); await fill(c, 'Master password', password); await fill(c, 'Type it again', password); await click(c, 'Make my account'); await link(c, 'Open my vault');
  await at(c, /^\/vault$/); await go(c, '/vault/new?kind=login', 1000); await field('Name').fill('Bicycle lock'); await field('Password').fill('first 1'); await click(c, 'Save'); await at(c, /\/vault\/[0-9a-f-]{36}$/); uid = db(A, `select hex(id) from users where email = '${email}'`);
});
await step('F-03 Dora offers it, and B holds nothing before Fred accepts', async () => {
  await go(d, '/admin/federation', 1000); await click(d, 'Copy a vault'); const g = d.getByRole('dialog'); await g.locator('select').selectOption({ label: await g.locator('option', { hasText: email }).innerText() }); await g.getByRole('group').locator('label').first().click(); await click(g, 'Save'); await proof(d, 'dora');
  await go(f, '/admin/federation', 500); const b = f.getByRole('button', { name: /^Accept request/ }); await until('Fred is asked', async () => (await b.count()) > 0, 90000); if (held() !== '0/0' || account() !== '0') throw new Error('B holds it already: ' + held());
  await b.last().click(); await proof(f, 'fred'); await until('B holds the login', async () => held() === '1/1', 60000);
});
await step('F-03 a change follows', async () => { await click(c, 'Edit').catch(() => link(c, 'Edit')); await field('Password').fill('second 2'); await click(c, 'Save'); return (await until('B has the change', async () => held() === '1/2', 60000)) + ' ms'; });
await step('F-05 the page names the home and the copy, and nothing waits', async () => { await go(c, '/storage', 1200); const t = await text(c, 700); if (!/My vault \| H \| \S+ \| In use \| 1 \| \S+ \| Replica \| Online/i.test(t) || /waiting for another/i.test(t)) throw new Error(t); });
await step('F-03 Dora stops the copying: B no longer holds it', async () => {
  await go(d, '/admin', 300); await go(d, '/admin/federation', 1000); await click(d, 'Choose the servers that copy ' + email); const g = d.getByRole('dialog'); await g.getByRole('group').locator('label').first().click(); say('   asks:', (await g.getByRole('status').innerText())); await click(g, 'Stop copying'); await proof(d, 'dora');
  await until('the copy is gone from B', async () => held() === '0/0' && account() === '0', 30000);
});
