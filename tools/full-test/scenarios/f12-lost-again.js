// F-12: a kept account that Fred has not allowed yet goes back to server A, once the two are paired again. First half: the same loss as
// in F-11, with a new person of f10b-member.js; then f01-pair.js pairs again; then f13-given-back.js.
const { execFileSync, spawn } = await import('node:child_process'); const letter = (base) => String.fromCharCode(97 + Number(new URL(base).port) - 9443);
const db = (base, q) => execFileSync('sqlite3', ['-readonly', `${W}/srv/data-${letter(base)}/db.sqlite3`, q], { encoding: 'utf8' }).trim();
const one = (act) => { spawn(W + '/one.sh', [letter(A), act], { detached: true, stdio: 'ignore' }).unref(); }, up = async () => { try { execFileSync('curl', ['-skf', '-o', '/dev/null', A + '/kem/v1/config']); return true; } catch { return false; } };
const f = await ensure('fred', '/admin/federation'), d = await ensure('dora', '/admin'), fm = f.locator('main'), email = st.people.member.email, host = new URL(A).host;
const peers = () => fm.getByRole('region', { name: /Servers in this federation/ }).first(), ask = () => f.getByRole('alertdialog').or(f.getByRole('dialog')).last(), row = () => fm.getByRole('row', { name: new RegExp(email.replace(/\./g, '\\.')) }).first();
const said = async (l) => (await l.innerText()).replace(/\s*\n+\s*/g, ' | ');
await step('F-12 A is gone, and Fred unpairs it anyway', async () => {
  one('stop'); await until('A is down', async () => !(await up())); await go(f, '/admin', 300); await go(f, '/admin/federation', 1000); await click(f, /^Unpair /); await ask().getByRole('button', { name: 'Unpair', exact: true }).click(); await proof(f, 'fred');
  const more = f.getByRole('button', { name: 'Unpair anyway' }), alone = async () => !(await peers().innerText()).includes(host); /* asked only when something could be lost */ await until('it is asked again, or done', async () => (await more.count()) > 0 || (await alone()), 90000); if (await more.count()) { await more.click(); await proof(f, 'fred'); } await until('B lists only itself', alone, 90000);
});
await step('F-12 A comes back', async () => { one('start'); await until('A is up', up, 60000); });
const find = async () => { await go(f, '/admin', 300); await go(f, '/admin/users', 1200); await fill(f, 'Search users', email); await sleep(1200); }, menu = async (name) => { await row().getByRole('button').last().click(); await f.getByRole('menuitem', { name }).click(); await sleep(500); };
await step('F-12 with no device left that can sign in, it is not allowed, and the dialog says why', async () => {
  await find(); if (!(await said(row())).includes('Kept from ' + host)) throw new Error(await said(row())); await menu(/^Sign out/); await ask().getByRole('button').last().click(); await proof(f, 'fred'); await sleep(800);
  await find(); await menu('Allow an account here'); const t = await said(ask()); await shot(f, 'f12-nobody', false); if (!/Nobody could sign in/.test(t) || (await ask().getByRole('button', { name: 'Allow an account here' }).isEnabled())) throw new Error(t); await ask().getByRole('button', { name: 'Cancel' }).click(); return t;
});
