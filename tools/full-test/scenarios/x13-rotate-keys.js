// X-13 on W: a person in no space rotates the account's keys with a second browser signed in. That browser is signed out, both read
// and write every item after a new sign-in, and the sign-in with the password goes on working. A person in a space rotates on the
// phone: see phone/x13-rotate.sh.
const who = 'ivo', me = (st.people[who] ??= { email: `ivo.${Date.now() % 1e6}@example.co`, name: 'Ivo Brandt', password: 'a long pass phrase for ivo' }), s = await ensure('sam', '/admin/settings');
const signUps = async (on) => { await go(s, '/admin/settings', 1200); const b = s.locator('main').getByLabel('Anyone may make an account', { exact: true }); if ((await b.isChecked()) !== on) { await b.locator('xpath=ancestor-or-self::label[1]').first().click(); await click(s, 'Save Who can make an account'); await proof(s, 'sam'); await sleep(900); } };
if (!me.made) { await signUps(true); const p = await person(who, { fresh: true }); await p.goto(A + '/sign-up'); await fill(p, 'Email', me.email); await fill(p, 'Name (optional)', me.name); await fill(p, 'Master password', me.password); await fill(p, 'Type it again', me.password); await click(p, 'Make my account'); await until('the account is made', async () => !(await p.getByLabel('Type it again').isVisible()), 60000); me.made = true; save(); await signUps(false); }
const a = await ensure(who, '/vault'), names = async (p) => { await go(p, '/vault', 1500); await p.locator('main').getByText('Before the rotation').first().waitFor({ timeout: 15000 }); return (await p.locator('main').getByRole('link').allInnerTexts()).map((x) => x.split('\n')[0]).filter(Boolean).sort(); };
const fresh = async () => { const c = await browser.newContext({ ignoreHTTPSErrors: true }), n = await c.newPage(); await n.goto(A + '/sign-in'); await n.getByLabel('Email').fill(me.email); await click(n, 'Continue');
  await n.getByRole('button', { name: 'Use my master password' }).click({ timeout: 4000 }).catch(() => {}); await n.getByLabel('Master password', { exact: true }).fill(me.password); await click(n, 'Open the vault'); await at(n, /^\/vault/); return n; };
await go(a, '/vault/new?kind=login', 1500); await fill(a, 'Name', 'Before the rotation'); await a.locator('main').getByRole('textbox', { name: 'Password', exact: true }).fill('old-root-1'); await click(a, 'Save'); await at(a, /^\/vault\/[0-9a-f-]{36}/); const item = new URL(a.url()).pathname;
let b = await fresh(); const before = await names(b); say(before.length + ' items');
await step('X-13 the keys are rotated on W', async () => {
  await go(a, '/security', 2000); const m = a.locator('main'); await m.getByRole('button', { name: 'Rotate keys', exact: true }).click(); await sleep(800); say((await m.innerText()).match(/This makes a new root key[\s\S]{0,500}/)?.[0]);
  const kit = m.getByLabel(/Recovery Kit/).last(); if (await kit.isChecked().catch(() => false)) await kit.uncheck();
  await m.getByRole('textbox', { name: 'Master password', exact: true }).last().fill(me.password); await m.getByRole('button', { name: 'Rotate keys now' }).click(); await until('it says so', async () => /The keys were rotated/.test(await m.innerText()), 60000);
});
await step('X-13 the other browser is signed out', async () => { await until('it says so', async () => /sign-in|session/i.test(b.url() + (await b.locator('body').innerText())), 15000); await b.context().close(); });
await step('X-13 every item opens after a new sign-in, and a new one goes both ways', async () => {
  b = await fresh(); const after = await names(b); if (after.join() !== before.join()) throw new Error('other items: ' + after.length + ' for ' + before.length);
  await go(b, item, 1500); await b.locator('main').getByRole('button', { name: /show the password/i }).first().click(); await b.getByText('old-root-1').waitFor({ timeout: 5000 });
  await go(b, '/vault/new?kind=login', 1500); await fill(b, 'Name', 'After the rotation'); await click(b, 'Save'); await at(b, /^\/vault\/[0-9a-f-]{36}/); await go(a, '/vault', 500); await until('on the first browser', async () => (await a.locator('main').innerText()).includes('After the rotation'), 15000); await b.context().close();
});
