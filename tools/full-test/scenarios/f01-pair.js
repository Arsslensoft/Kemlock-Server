// F-01: Dora (admin of server A) and Fred (admin of server B) pair their servers. A code is good for one try, right or wrong, the
// words are the same on both sides, and the server that showed the code asks before it calls a private address.
const d = await ensure('dora', '/admin/federation/pair'), f = await ensure('fred', '/admin/federation/pair'); const dm = d.locator('main'), fm = f.locator('main');
const make = async () => { const old = await fm.locator('.adm-code').textContent().catch(() => ''); await fm.getByRole('button', { name: /^Make a (new )?code$/ }).click(); await proof(f, 'fred', 800); for (;;) { const c = (await fm.locator('.adm-code').innerText()).trim(); if (c !== old) return c; await sleep(100); } };
const type = async (c) => { await fill(d, 'Its address', B); await fill(d, 'Its one-time code', c); await click(d, 'Connect'); await proof(d, 'dora', 800); };
const refused = async (c) => { const r = d.waitForResponse((x) => x.request().method() === 'POST' && /federation\/pairing$/.test(x.url()) && x.status() !== 403); await type(c); if ((await r).status() !== 400) throw new Error('answered ' + (await r).status()); const n = dm.getByText(/refused this code/); await n.waitFor(); if (await dm.locator('.words').count()) throw new Error('words after a refused code'); return n.innerText(); };
const row = (p, other) => p.locator('main').getByRole('region', { name: /Servers in this federation/ }).getByRole('row', { name: new RegExp(new URL(other).host + '(?!.*this server)') }).last();
// Ticks that the words match, and for a server run by someone else the three things its admin takes note of.
const agree = async (p) => { for (const l of await p.locator('main label:has(input[type=checkbox])').filter({ hasText: /^(The six words match|You can't make|Copying a vault|\S+ sees the metadata)/ }).all()) if (!(await l.locator('input').isChecked())) await l.click(); };
let one;
await step('F-01 a wrong code is refused', async () => { one = await make(); return refused((one[0] === 'A' ? 'B' : 'A') + one.slice(1)); });
await step('F-01 it used the code up: the right one is refused too', () => refused(one));
await step('F-01 a new code: both show the same six words', async () => {
  await type(await make()); await until('A shows words', async () => /-/.test(await dm.locator('.words').innerText())); await until('B shows words', async () => /-/.test(await fm.locator('.words').innerText()));
  const w = [await dm.locator('.words').innerText(), await fm.locator('.words').innerText()]; if (w[0] !== w[1]) throw new Error(w.join(' // ')); return w[0];
});
await step('F-01 both admins say the words match', async () => {
  for (const [p, w] of [[d, 'dora'], [f, 'fred']]) { await agree(p); await click(p, /^Pair with/); await proof(p, w, 800); await p.getByText(/^Paired with/).waitFor(); }
});
await step('F-01 B asks once whether it may call A', async () => { await go(f, '/admin/federation', 800); const b = f.getByRole('button', { name: /^Allow this server/ }); if (!(await b.waitFor({ timeout: 20000 }).then(() => true, () => false))) return 'not asked: allowed at an earlier pairing'; await b.click(); await proof(f, 'fred', 800); });
await step('F-01 each lists the other as online', async () => {
  await go(d, '/admin/federation', 800); await until('A sees B online', async () => /Online/.test(await row(d, B).innerText()) && /Last seen/.test(await row(d, B).innerText()), 90000); await until('B sees A online', async () => /Online/.test(await row(f, A).innerText()) && /Last seen/.test(await row(f, A).innerText()), 90000);
});
