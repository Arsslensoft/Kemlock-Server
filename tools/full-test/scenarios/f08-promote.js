// F-08: server A is gone for good. Fred makes B the home of a vault A copied to it; when A comes back, Dora hands the home over and A
// steps back, with nothing lost. A new person each time. The servers are paired (f01-pair.js), A lets anyone make an account, and
// one.sh stops and starts A, so A must be a server of your own. The databases are only read.
const { execFileSync, spawn } = await import('node:child_process'); const letter = (base) => String.fromCharCode(97 + Number(new URL(base).port) - 9443);
const db = (base, q) => execFileSync('sqlite3', ['-readonly', `${W}/srv/data-${letter(base)}/db.sqlite3`, q], { encoding: 'utf8' }).trim();
const one = (act) => { spawn(W + '/one.sh', [letter(A), act], { detached: true, stdio: 'ignore' }).unref(); }, up = async () => { try { execFileSync('curl', ['-skf', '-o', '/dev/null', A + '/kem/v1/config']); return true; } catch { return false; } };
const tag = Date.now() % 1e6, who = 'moved', email = `nora.${tag}@example.co`, password = 'a long pass phrase for nora ' + tag; st.people[who] = { email, name: 'Nora Vale', password, base: A }; save();
const n = await person(who, { fresh: true }), f = await ensure('fred', '/admin/federation'); let d = await ensure('dora', '/admin/federation'), uid; const nm = n.locator('main'), field = (x) => nm.getByRole('textbox', { name: x, exact: true });
const items = (s) => db(s, `select group_concat(revision) from items where kind = 'login' and hex(owner_id) = '${uid}'`), home = (s) => db(s, `select epoch || ' ' || hex(home) from vault_federation where hex(owner_id) = '${uid}'`);
await step('F-08 a vault of A, copied to B', async () => {
  await n.goto(A + '/sign-up'); await fill(n, 'Email', email); await fill(n, 'Name (optional)', 'Nora Vale'); await fill(n, 'Master password', password); await fill(n, 'Type it again', password); await click(n, 'Make my account'); await link(n, 'Open my vault');
  await at(n, /^\/vault$/); await go(n, '/vault/new?kind=login', 1000); await field('Name').fill('Garage door'); await field('Password').fill('first 1'); await click(n, 'Save'); await at(n, /\/vault\/[0-9a-f-]{36}$/); uid = db(A, `select hex(id) from users where email = '${email}'`);
  await go(d, '/admin', 11000); /* the console reads its list of vaults again after 10 s */ await go(d, '/admin/federation', 1500); await click(d, 'Copy a vault'); const g = d.getByRole('dialog'); await g.locator('select').selectOption({ label: await g.locator('option', { hasText: email }).innerText() }); await g.getByRole('group').locator('label').first().click(); await click(g, 'Save'); await proof(d, 'dora');
  await go(f, '/admin', 300); await go(f, '/admin/federation', 500); const b = f.getByRole('button', { name: /^Accept request/ }); await until('Fred is asked', async () => (await b.count()) > 0, 90000); await b.last().click(); await proof(f, 'fred'); await until('B holds the login', async () => items(B) === '1', 90000);
});
await step('F-08 a last change on A, and A is gone', async () => { await nm.getByRole('button', { name: 'Edit', exact: true }).or(nm.getByRole('link', { name: 'Edit', exact: true })).first().click(); await field('Password').fill('last 2'); await click(n, 'Save'); await until('A has the change', async () => items(A) === '2'); one('stop'); await until('A is down', async () => !(await up())); return 'B holds revision ' + items(B); });
await step('F-08 Fred makes B the home', async () => {
  await until('B says A is offline', async () => /has been offline since/.test(await f.locator('main').innerText()), 240000); await f.getByRole('button', { name: 'Promote to home: this server for ' + email }).click(); const g = f.locator('#promote'); await g.locator('label').first().click(); await g.getByRole('button', { name: 'Promote to home' }).click(); await proof(f, 'fred');
  await until('B is the home', async () => home(B).startsWith('2 '));
});
await step('F-08 A is back: Dora is asked, and hands the home over', async () => {
  one('start'); await until('A is up', up, 60000); d = await signIn('dora', { fresh: true }); await go(d, '/admin/federation', 1000); const b = d.getByRole('button', { name: `Hand over the home of ${email} to` }); await until('Dora is asked', async () => (await b.count()) > 0, 330000); await b.click(); await proof(d, 'dora').catch(() => {}); // a slow answer: the next line tells
  await until('A steps back', async () => home(A) === home(B), 60000);
});
await step('F-08 nothing is lost, and there is one home', async () => { const ms = await until('both hold the last change', async () => items(A) === '2' && items(B) === '2', 60000); await go(d, '/admin/federation', 1000); if (/two homes/i.test(await d.locator('main').innerText())) throw new Error('two homes'); return ms + ' ms, ' + home(A); });
