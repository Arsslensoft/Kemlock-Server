// S-04: a code by mail as the second step, and as the proof that it is you. A used code and one that a newer code replaced are refused. Leaves the mailed codes on: s03-address.js goes on from here.
// `nell` has a master password and no other second step; an address that is new to the server has to be signed up first.
const who = globalThis.mailWho ?? 'nell', me = (st.people[who] ??= { email: who + '@example.co', name: 'Nell Ford', password: 'a long pass phrase for ' + who }); save();
const flat = async (l) => (await l.innerText()).replace(/\s*\n+\s*/g, ' | ');
const mine = () => mails().filter((x) => x.to.includes(me.email) && /code/i.test(x.subject)), digits = (m) => m.body.match(/code is (\d+)/)[1];
/** Runs `f`, waits for the mail with a code it sends, and gives the code. */
const mailed = async (f) => { const n = mine().length; await f(); await until('the mail came', async () => mine().length > n, 30000); const m = mine().at(-1); say('   ', m.subject); return digits(m); };
const row = async (p) => (await flat(p.locator('main'))).match(/Email code \|.{0,200}/)[0];
const p = await person(who, { fresh: true }), m = p.locator('main'), box = p.getByLabel('Code from the mail');
const toStep = async () => { await p.evaluate(() => sessionStorage.clear()).catch(() => {}); await signIn(who, { noCode: true, noWait: true }); await box.waitFor({ timeout: 60000 }); };
const refused = async (c) => { await box.fill(c); await click(p, 'Open the vault'); const a = p.getByRole('alert').first(); await a.waitFor(); await sleep(400); if (/\/vault$/.test(p.url())) throw new Error('signed in with it'); return flat(a); };
await signIn(who);
await step('S-04 turn the mailed codes on', async () => {
  await go(p, '/security', 1500); if (/^Email code \|[^|]*\| On/.test(await row(p))) return 'on already';
  await click(p, 'Set up', 1); await sleep(500); const c = await mailed(async () => { await click(p, 'Send a code'); }); await fill(p, 'The code from the email', c); const pw = p.getByLabel('Your master password, to prove it is you'); if (await pw.isVisible()) await pw.fill(me.password); await shot(p, 's-s04-set-up'); await click(p, 'Turn on'); await until('the codes are on', async () => /^Email code \|[^|]*\| On/.test(await row(p))); await shot(p, 's-s04-on'); return row(p);
});
let first, used;
await step('S-04 the password asks for the mailed code; a wrong one is refused', async () => { const n = Date.now(); first = await mailed(toStep); await shot(p, 's-s04-asked'); say('   ', await text(p, 500, 'body'), Date.now() - n, 'ms'); return refused(first === '111111' ? '222222' : '111111'); });
await step('S-04 after "send again" the first code is refused and the new one signs in', async () => {
  const again = p.getByRole('button', { name: /Send|Mail/i }).last(); await until('may be sent again', async () => again.isEnabled(), 45000); used = await mailed(() => again.click()); const said = await refused(first); await box.fill(used); await click(p, 'Open the vault'); await at(p, /^\/vault$/, 20000); return said;
});
await step('S-04 the used code is refused at the next sign-in', async () => { const c = await mailed(toStep); const said = await refused(used); await box.fill(c); await click(p, 'Open the vault'); await at(p, /^\/vault$/, 20000); return said; });
await step('S-04 a mailed code proves it is you; the same one does not work twice', async () => {
  await go(p, '/security', 1500); const c = await mailed(() => click(p, 'Show the code')); await fill(p, 'The code from the email', c); await click(p, 'Show the code'); await btn(p, 'Copy the recovery code').waitFor(); await click(p, 'Hide the code'); await sleep(400);
  await mailed(() => click(p, 'Show the code')); await fill(p, 'The code from the email', c); await click(p, 'Show the code'); const a = p.getByRole('alert').first(); await a.waitFor(); await shot(p, 's-s04-proof-refused'); if (await btn(p, 'Copy the recovery code').isVisible()) throw new Error('shown again with a used code'); return flat(a);
});
