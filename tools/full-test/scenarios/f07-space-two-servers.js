// F-07: a space of server A, copied to server B. Paul's account is on A, Frida's on B, and both may edit. What one changes shows on the
// other's open page, and what Paul lets Frida do holds on B too. Set st.space to the path of that space and st.shared to its login's.
const p = await ensure('paul', '/spaces'), fr = await ensure('frida', '/spaces'); const pm = p.locator('main'), fm = fr.locator('main'); await trust(fr, st.space, p);
// A new pairing (f01-pair.js) copies nothing by itself: Dora chooses B for the space again, and Fred accepts unless B still holds it.
const { execFileSync } = await import('node:child_process'); const rev = (base) => execFileSync('sqlite3', ['-readonly', `${W}/srv/data-${String.fromCharCode(97 + Number(new URL(base).port) - 9443)}/db.sqlite3`, `select revision from items where lower(hex(id)) = '${st.shared.split('/').pop().replace(/-/g, '')}'`], { encoding: 'utf8' }).trim();
await step('F-07 the space is copied to B', async () => {
  const d = await ensure('dora', '/admin/federation'), f = await ensure('fred', '/admin/federation'), row = d.locator('main').getByRole('row').filter({ hasText: 'Space of paul@example.co' }).first();
  if (!/Local/.test(await row.innerText())) return 'copied already';
  await row.getByRole('button', { name: /^Choose the servers/ }).click(); const g = d.getByRole('dialog'); await g.getByRole('group').locator('label').first().click(); await click(g, 'Save'); await proof(d, 'dora');
  return (await until('B holds the space as A does', async () => { await go(f, '/admin', 100); await go(f, '/admin/federation', 700); const b = f.getByRole('button', { name: /^Accept request/ }); if (await b.count()) { await b.last().click(); await proof(f, 'fred'); } return rev(A) === rev(B); }, 90000)) + ' ms';
});
// After f04-failover.js or a promotion, nothing about its people can change until an owner confirms where the space lives now.
await step('F-07 Paul confirms the move, when the space lives on another server since', async () => {
  await go(p, st.space, 2500); const b = pm.getByRole('button', { name: 'Confirm the move', exact: true }); if (!(await b.count())) return 'nothing to confirm';
  await b.click(); await until('it is confirmed', async () => /The move is now confirmed/.test(await pm.innerText()) || (await b.count()) === 0, 20000);
});
const tag = Date.now() % 1e5; await go(p, st.shared, 1200); await go(fr, st.shared, 1200);
const rename = async (q, name) => { const m = q.locator('main'); await m.getByRole('button', { name: 'Edit', exact: true }).or(m.getByRole('link', { name: 'Edit', exact: true })).first().click(); const f = m.getByRole('textbox', { name: 'Name', exact: true }); await f.fill(name); await click(q, 'Save'); await until(name + ' is saved', async () => (await m.innerText()).includes(name)); };
const lets = async (what) => { await go(p, st.space, 1500); await pm.getByLabel('Person or group').selectOption({ label: 'Frida Moss' }); await pm.getByLabel('Permission').selectOption({ label: what }); await click(p, 'Grant'); await until('A says ' + what, async () => new RegExp('Frida Moss → [^\\n]*\\n+' + what + '\\n').test(await pm.innerText())); };
const canEdit = async () => (await fm.getByRole('button', { name: 'Edit', exact: true }).or(fm.getByRole('link', { name: 'Edit', exact: true })).count()) > 0;
await step('F-07 Paul edits on A, and it shows on B', async () => { const n = 'Drill A ' + tag; await rename(p, n); return (await until('on B', async () => (await fm.innerText()).includes(n), 60000)) + ' ms'; });
await step('F-07 Frida edits on B, and it shows on A', async () => { const n = 'Drill B ' + tag; await rename(fr, n); return (await until('on A', async () => (await pm.innerText()).includes(n), 60000)) + ' ms'; });
await step('F-07 Paul lets Frida only look: B takes the edit away', async () => { await lets('Can view'); const ms = await until('B offers no Edit', async () => !(await canEdit()), 60000); return ms + ' ms'; });
await step('F-07 Paul lets Frida edit again', async () => { await lets('Can edit'); return (await until('B offers Edit', canEdit, 60000)) + ' ms'; });
await step('F-07 on B, Frida is a member and cannot change who is in the space', async () => { await go(fr, st.space, 1500); const t = await text(fr, 1500); if (!/Your role: Member/.test(t) || /Invite people|Change role/.test(t)) throw new Error(t); return t.slice(0, 300); });
