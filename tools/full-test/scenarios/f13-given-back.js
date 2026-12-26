// F-12, second half: Fred lets server A look after the kept account again. Nothing else of theirs changes on B.
const { execFileSync } = await import('node:child_process'); const letter = (base) => String.fromCharCode(97 + Number(new URL(base).port) - 9443);
const db = (base, q) => execFileSync('sqlite3', ['-readonly', `${W}/srv/data-${letter(base)}/db.sqlite3`, q], { encoding: 'utf8' }).trim();
const f = await ensure('fred', '/admin/users'), fm = f.locator('main'), email = st.people.member.email, host = new URL(A).host;
const ask = () => f.getByRole('alertdialog').or(f.getByRole('dialog')).last(), row = () => fm.getByRole('row', { name: new RegExp(email.replace(/\./g, '\\.')) }).first(), said = async (l) => (await l.innerText()).replace(/\s*\n+\s*/g, ' | ');
const find = async () => { await go(f, '/admin', 300); await go(f, '/admin/users', 1200); await fill(f, 'Search users', email); await sleep(1200); };
await step('F-12 Fred lets A look after it again', async () => {
  await find(); const before = await said(row()); if (!before.includes('Kept from ' + host)) throw new Error(before); await row().getByRole('button').last().click(); await f.getByRole('menuitem', { name: `Let ${host} look after it again` }).click(); const t = await said(ask()); await shot(f, 'f12-back', false);
  await ask().getByRole('button').last().click(); await proof(f, 'fred'); await find(); await until('it is no longer kept', async () => !/Kept from/.test(await said(row()))); return t;
});
await step('F-12 B follows A for it', async () => { const r = db(B, `select r.origin is null, (select role from users where id = r.user_id) from replicated_accounts r join users u on u.id = r.user_id where u.email = '${email}'`); if (!/^1\|user$/i.test(r)) throw new Error(r); });
