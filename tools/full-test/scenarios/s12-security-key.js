// S-12: a passkey that opens the vault with no password, and a security key as the second step, each with a virtual authenticator. Takes both away again at the end.
// `kit` has a master password and no second step; an address that is new to the server is signed up first (the server must take sign-ups).
const who = globalThis.keyWho ?? 'kit', me = (st.people[who] ??= { email: who + '@example.dev', name: 'Kit Lowe', password: 'a long pass phrase for ' + who }); save();
const p = await person(who, { fresh: true }), m = p.locator('main'), cdp = await p.context().newCDPSession(p); await cdp.send('WebAuthn.enable');
const device = async (o) => (await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true, ...o } })).authenticatorId;
const unplug = (authenticatorId) => cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId });
const signOut = async () => { await p.evaluate(() => sessionStorage.clear()); await p.goto(A + '/sign-in'); await p.getByLabel('Email').waitFor(); };
const flat = async (l) => (await l.innerText()).replace(/\s*\n+\s*/g, ' | ');
const prove = async () => { await p.getByLabel('Your master password, to prove it is you').fill(me.password); };
const removePasskeys = async () => { while (await p.getByTestId('passkey').count()) { const n = await p.getByTestId('passkey').count(); await click(p, 'Remove Passkey'); await prove(); await click(p, 'Remove the passkey'); await until('one passkey less', async () => (await p.getByTestId('passkey').count()) < n); } };
// A key with a PIN: a proof that it is you takes no key without one, a second step does.
const usb = { transport: 'usb', hasResidentKey: false, hasPrf: false }, noPin = { ...usb, hasUserVerification: false, isUserVerified: false };
let phone, key;
await step('S-12 signed in with the password alone', async () => { await signIn(who); await go(p, '/security', 1500); await removePasskeys(); });
await step('S-12 add a passkey that opens the vault', async () => {
  phone = await device({}); await click(p, 'Add a passkey'); await prove(); await shot(p, 's-s12-passkey-form'); const t = Date.now(); await btn(p, 'Add a passkey', -1).click(); await p.getByTestId('passkey').first().waitFor(); return Date.now() - t + ' ms: ' + (await flat(p.getByTestId('passkey').first()));
});
await step('S-12 the passkey signs in and opens the vault with no password', async () => {
  await signOut(); await p.getByLabel('Email').fill(me.email); await click(p, 'Continue'); const t = Date.now(); await click(p, 'Sign in with a passkey'); await at(p, /^\/vault$/, 20000); const c = await cdp.send('WebAuthn.getCredentials', { authenticatorId: phone }); return `${Date.now() - t} ms, ${c.credentials.length} credential, used ${c.credentials[0].signCount} times`;
});
await step('S-12 a passkey the server does not know is refused', async () => {
  await unplug(phone); phone = undefined; const other = await device({}); await signOut(); await p.getByLabel('Email').fill(me.email); await click(p, 'Continue'); await click(p, 'Sign in with a passkey'); const a = p.getByRole('alert').first(); await a.waitFor(); await unplug(other); return flat(a);
});
await step('S-12 add a security key as the second step', async () => {
  await signIn(who); await go(p, '/security', 1500); key = await device(usb);
  await click(p, 'Add a key'); await fill(p, 'Name for this key', 'Test key'); await prove(); await shot(p, 's-s12-key-form'); await click(p, 'Register the key'); await until('the key is listed', async () => /Test key/.test(await m.innerText())); await shot(p, 's-s12-key'); return (await flat(m)).match(/Security key \|.{0,200}/)[0];
});
await step('S-12 the password then asks for the key, and the key signs in', async () => {
  await signOut(); await signIn(who, { noCode: true, noWait: true }); const b = btn(p, 'Use your security key'); await b.waitFor({ timeout: 20000 }); const asked = await text(p, 400, 'body'); await shot(p, 's-s12-key-asked'); const t = Date.now(); await b.click(); await at(p, /^\/vault$/, 20000); return `${Date.now() - t} ms: ${asked}`;
});
await step('S-12 another key is refused, and the right one still works after it', async () => {
  const mine = (await cdp.send('WebAuthn.getCredentials', { authenticatorId: key })).credentials[0]; await unplug(key); const other = await device(noPin); await signOut(); await signIn(who, { noCode: true, noWait: true }); await btn(p, 'Use your security key').click(); const a = p.getByRole('alert').first(); await a.waitFor({ timeout: 90000 }); await shot(p, 's-s12-key-refused'); if (/vault/.test(p.url())) throw new Error('signed in');
  const said = await flat(a); await unplug(other); key = await device(usb); await cdp.send('WebAuthn.addCredential', { authenticatorId: key, credential: mine }); await click(p, 'Use your security key'); await at(p, /^\/vault$/, 20000); return said;
});
let old;
const recovery = async (typed) => { await signOut(); await signIn(who, { noCode: true, noWait: true }); await click(p, 'Use your recovery code'); await fill(p, 'Recovery code', typed); await click(p, 'Open the vault'); };
await step('S-12 show the recovery code; the key proves it is you', async () => {
  await go(p, '/security', 1500); await click(p, 'Show the code'); await sleep(800); await shot(p, 's-s12-recovery-ask'); say('   ', (await flat(m)).match(/Recovery code \|.{0,420}/)[0]); await click(p, 'Use a security key'); await sleep(1200); await shot(p, 's-s12-recovery-proof'); say('   ', (await flat(m)).match(/Recovery code \|.{0,420}/)[0]); const more = btn(p, 'Show the code'); if (await more.isVisible()) await more.click(); await btn(p, 'Copy the recovery code').waitFor(); await shot(p, 's-s12-recovery'); old = (await flat(m)).match(/\b[A-Z0-9]{4,5}(?:[ -][A-Z0-9]{4,5}){3,}\b/)[0]; return old.length + ' characters';
});
await step('S-12 the recovery code signs in and turns two-step login off', async () => {
  await recovery(old); await at(p, /^\/vault$/, 20000); await go(p, '/security', 1800); const t = (await flat(m)).match(/Security key \|.{0,120}/)[0]; if (/Test key/.test(t)) throw new Error('the key is still on: ' + t); return t;
});
await step('S-12 the used recovery code is refused once a step is on again', async () => {
  await click(p, 'Add a key'); await fill(p, 'Name for this key', 'Test key'); await prove(); await unplug(key); key = await device(usb); await click(p, 'Register the key'); await until('the key is listed', async () => /Test key/.test(await m.innerText()));
  await recovery(old); const a = p.getByRole('alert').first(); await a.waitFor(); if (/vault/.test(p.url())) throw new Error('signed in'); const said = await flat(a); await click(p, 'Use your security key'); await at(p, /^\/vault$/, 20000); return said;
});
await step('S-12 take the key and the passkey away', async () => {
  await go(p, '/security', 1500); await click(p, 'Remove Test key'); await sleep(600); await shot(p, 's-s12-remove'); await click(p, 'Use a security key'); await sleep(1000); await click(p, 'Turn it off'); await until('the key is gone', async () => !/Test key/.test(await m.innerText()));
  await removePasskeys();
  return (await flat(m)).match(/Two-step login \|.{0,420}/)[0];
});
