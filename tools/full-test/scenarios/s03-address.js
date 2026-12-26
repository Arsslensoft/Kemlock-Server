// S-03: the address of an account changes only when the link in the mail to the new one is opened; then the old one no longer signs in, and the mailed codes go to the new one.
// `nell` has a master password and mailed codes on (s04-mailed-code.js turns them on).
const who = globalThis.mailWho ?? 'nell', me = st.people[who], from = me.email, to = `${who}.${Date.now().toString(36)}@example.dev`;
const flat = async (l) => (await l.innerText()).replace(/\s*\n+\s*/g, ' | ');
const sent = (addr, re) => mails().filter((x) => x.to.includes(addr) && re.test(x.subject));
const newest = async (addr, re, n) => { await until(`a mail to ${addr}`, async () => sent(addr, re).length > n, 30000); const m = sent(addr, re).at(-1); say('   ', m.subject); return m; };
const p = await person(who, { fresh: true }), m = p.locator('main'), box = p.getByLabel('Code from the mail');
/** Signs in with `email`; gives the address the code went to. */
const comeIn = async (email) => { me.email = email; const n = sent(email, /code/i).length; await p.evaluate(() => sessionStorage.clear()).catch(() => {}); await signIn(who, { noCode: true, noWait: true }); await box.waitFor({ timeout: 60000 }); const c = (await newest(email, /code/i, n)).body.match(/code is (\d+)/)[1]; await box.fill(c); await click(p, 'Open the vault'); await at(p, /^\/vault$/, 30000); };
await comeIn(from); let href;
await step('S-03 ask for the new address, with the password and a mailed code', async () => {
  await go(p, '/profile', 1500); await m.getByRole('textbox', { name: 'Email', exact: true }).fill(to); await sleep(500); await fill(p, 'Current master password', me.password); await shot(p, 's-s03-ask');
  const mailMe = btn(p, 'Email me a code'); if (await mailMe.isVisible()) { const n = sent(from, /code/i).length; await mailMe.click(); /* the server mails one code in 30 seconds */ await sleep(3000); if (sent(from, /code/i).length === n) { say('    refused:', (await m.getByRole('alert').allInnerTexts()).join(' | ')); await sleep(29000); await mailMe.click(); } await fill(p, 'Second-step code', (await newest(from, /code/i, n)).body.match(/code is (\d+)/)[1]); }
  const n = sent(to, /address/i).length; await click(p, 'Save'); href = (await newest(to, /address/i, n)).body.match(/https:\/\/\S+confirm-email\?token=[\w-]+/)[0]; await sleep(500); await shot(p, 's-s03-asked'); return (await flat(m)).match(/(We sent|Waiting for).{0,160}/)?.[0];
});
await step('S-03 until the link is opened the old address still signs in', async () => { await comeIn(from); return p.url(); });
await step('S-03 the link confirms the new address, once', async () => {
  const q = await person(who + '-mail', { fresh: true }); await q.goto(href); await sleep(800); await shot(q, 's-s03-link'); if (/token/.test(q.url())) throw new Error('the token stays in the address bar'); say('   ', await text(q, 300, 'body')); await click(q, 'Change the address').catch(() => q.getByRole('button').first().click()); await until('confirmed', async () => (await text(q, 500, 'body')).includes(to)); await shot(q, 's-s03-done'); const done = await text(q, 400, 'body');
  await q.goto(href); await sleep(600); await q.getByRole('button').first().click(); await sleep(1200); await shot(q, 's-s03-link-again'); say('    again:', await text(q, 400, 'body')); return done;
});
await step('S-03 the page that was open is signed out', async () => { await until('signed out', async () => /sign-in/.test(p.url()), 40000); return text(p, 300, 'body'); });
await step('S-03 the old address no longer signs in', async () => { me.email = from; await signIn(who, { noCode: true, noWait: true }); await p.getByRole('alert').first().waitFor({ timeout: 30000 }); await shot(p, 's-s03-old'); if (/vault/.test(p.url())) throw new Error('signed in'); return flat(p.getByRole('alert').first()); });
await step('S-03 the new one does, and the code goes there', async () => { const n = sent(from, /code/i).length; await comeIn(to); save(); if (sent(from, /code/i).length > n) throw new Error('a code went to the old address too'); await go(p, '/security', 1500); return (await flat(m)).match(/Email code \|.{0,60}/)[0]; });
if (me.email !== to) { me.email = /sign-in/.test(p.url()) ? me.email : to; save(); }
say('mails about it:', mails().filter((x) => x.to.includes(from) || x.to.includes(to)).slice(-6).map((x) => x.to + ': ' + x.subject).join(' ; '));
