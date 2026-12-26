// F-11: server A is lost for good, and Fred unpairs it. The account he held a copy of stays on B, marked as kept from A, and gets no new
// way to sign in until he allows it. Runs after f10b-member.js, whose Gil is on B only because of Paul's space, and leaves
// the servers unpaired: f01-pair.js pairs them again.
const { execFileSync, spawn } = await import('node:child_process'); const letter = (base) => String.fromCharCode(97 + Number(new URL(base).port) - 9443);
const db = (base, q) => execFileSync('sqlite3', ['-readonly', `${W}/srv/data-${letter(base)}/db.sqlite3`, q], { encoding: 'utf8' }).trim();
const one = (act) => { spawn(W + '/one.sh', [letter(A), act], { detached: true, stdio: 'ignore' }).unref(); }, up = async () => { try { execFileSync('curl', ['-skf', '-o', '/dev/null', A + '/kem/v1/config']); return true; } catch { return false; } };
const f = await ensure('fred', '/admin/federation'), d = await ensure('dora', '/admin'), fm = f.locator('main'), email = st.people.member.email, host = new URL(A).host;
const peers = () => fm.getByRole('region', { name: /Servers in this federation/ }).first(), ask = () => f.getByRole('alertdialog').or(f.getByRole('dialog')).last(), row = () => fm.getByRole('row', { name: new RegExp(email.replace(/\./g, '\\.')) }).first();
const said = async (l) => (await l.innerText()).replace(/\s*\n+\s*/g, ' | ');
await step('F-11 A is gone, and Fred unpairs it anyway', async () => {
  one('stop'); await until('A is down', async () => !(await up())); await go(f, '/admin', 300); await go(f, '/admin/federation', 1000); await click(f, /^Unpair /); say('   asks:', await said(ask())); await ask().getByRole('button', { name: 'Unpair', exact: true }).click(); await proof(f, 'fred');
  const more = f.getByRole('button', { name: 'Unpair anyway' }), alone = async () => !(await peers().innerText()).includes(host); /* asked only when something could be lost */ await until('it is asked again, or done', async () => (await more.count()) > 0 || (await alone()), 90000); if (await more.count()) { say('   asks again:', (await said(ask())).slice(0, 700)); await more.click(); await proof(f, 'fred'); } await until('B lists only itself', alone, 90000); say('   then:', (await said(fm)).slice(0, 400));
});
const find = async () => { await go(f, '/admin', 300); await go(f, '/admin/users', 1200); await fill(f, 'Search users', email); await sleep(1200); };
await step('F-11 the account stays, and says where from', async () => { await find(); const t = await said(row()); await shot(f, 'f11-kept', false); if (!t.includes('Kept from ' + host)) throw new Error(t); return t; });
await step('F-11 Fred allows it, and is told what that means', async () => {
  await row().getByRole('button').last().click(); await f.getByRole('menuitem', { name: 'Allow an account here' }).click(); const t = await said(ask()); await shot(f, 'f11-allow', false); await ask().getByRole('button', { name: 'Allow an account here' }).click(); await proof(f, 'fred'); await find(); await until('it is an account like any other', async () => !/Kept from/.test(await said(row()))); return t;
});
await step('F-11 A comes back', async () => { one('start'); await until('A is up', up, 60000); await go(d, '/admin/federation', 1500); say('   A says:', (await said(d.locator('main'))).slice(330, 800)); });
